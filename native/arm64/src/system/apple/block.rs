//! VMApple VirtIO storage. AUX and system are independent, fixed-size
//! sparse images. No pass-through, discard, or implicit image growth.
use super::{
    DISKS, MAX_REQUEST, SECTOR_SIZE,
    queue::{Chain, Dma},
};
use anyhow::{Context, Result, ensure};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const READ: u32 = 0;
const WRITE: u32 = 1;
const FLUSH: u32 = 4;
const GET_ID: u32 = 8;
const APPLE_BARRIER: u32 = 0x10000;

const IO_ERROR: u8 = 1;
const UNSUPPORTED: u8 = 2;

pub(super) struct Disk {
    file: File,
    pub name: &'static str,
    pub config: [u8; 96],
    capacity: u64,
    pub reads: u64,
    pub writes: u64,
    pub written_bytes: u64,
    pub flushes: u64,
    pub barriers: u64,
    pub unsupported: u64,
    seen_virtio_read: bool,
    seen_virtio_write: bool,
    verbose: bool,
}

impl Disk {
    pub fn open(dir: &Path, index: usize, verbose: bool) -> Result<Self> {
        let (name, capacity) = DISKS[index];
        let path = dir.join(name);
        let file = File::options()
            .read(true)
            .write(true)
            .open(&path)
            .with_context(|| path.display().to_string())?;
        let info = file.metadata()?;
        ensure!(
            info.is_file() && info.len() == capacity && path.symlink_metadata()?.is_file(),
            "invalid VMApple disk {name}"
        );
        file.try_lock().with_context(|| format!("locking {name}"))?;
        let mut config = [0; 96];
        config[..8].copy_from_slice(&(capacity / SECTOR_SIZE).to_le_bytes());
        config[12..16].copy_from_slice(&8u32.to_le_bytes()); // seg_max
        config[20..24].copy_from_slice(&(SECTOR_SIZE as u32).to_le_bytes());
        config[34] = 1;
        config[60] = (index + 1) as u8; // Apple type 1 system, 2 AUX
        Ok(Self {
            file,
            name,
            capacity,
            config,
            reads: 0,
            writes: 0,
            written_bytes: 0,
            flushes: 0,
            barriers: 0,
            unsupported: 0,
            seen_virtio_read: false,
            seen_virtio_write: false,
            verbose,
        })
    }

    // BDIF and VirtIO must use the same locked file, including on Windows.
    pub fn boot_io(&mut self, offset: u64, buf: &mut [u8], write: bool) -> Result<()> {
        let end = offset.checked_add(buf.len() as u64);
        ensure!(
            !buf.is_empty() && end.is_some_and(|end| end <= self.capacity),
            "invalid boot disk range"
        );
        self.file.seek(SeekFrom::Start(offset))?;
        if write {
            self.write(buf)?;
        } else {
            self.file.read_exact(buf)?;
            self.reads += 1;
        }
        Ok(())
    }

    fn write(&mut self, data: &[u8]) -> Result<()> {
        self.file.write_all(data)?;
        self.written_bytes += data.len() as u64;
        self.writes += 1;
        Ok(())
    }

    pub fn read_nvram(&mut self, data: &mut [u8]) -> Result<()> {
        // VMApple AUX region 2, the bank written by AppleVirtIOUtilStorageDevice.
        self.file.seek(SeekFrom::Start(10 << 20))?;
        self.file.read_exact(data)?;
        Ok(())
    }

    fn offset(&self, sector: u64, len: usize) -> Option<u64> {
        let len = len as u64;
        if len == 0 || len > MAX_REQUEST as u64 || !len.is_multiple_of(SECTOR_SIZE) {
            return None;
        }
        let offset = sector.checked_mul(SECTOR_SIZE)?;
        (offset.checked_add(len)? <= self.capacity).then_some(offset)
    }

    pub fn flush(&self) -> Result<()> {
        self.file
            .sync_all()
            .with_context(|| format!("flushing {}", self.name))
    }

    pub fn request(&mut self, dma: &mut Dma<'_>, chain: &Chain) -> Result<u32> {
        ensure!(
            chain.readable >= 16 && chain.writable >= 1,
            "short VirtIO block request"
        );
        let request = chain.read(dma)?;
        let (header, payload) = request.split_at(16);
        let op = u32::from_le_bytes(header[..4].try_into()?);
        let sector = u64::from_le_bytes(header[8..].try_into()?);
        let mut reply = vec![0; chain.writable];
        let (status, data) = reply.split_last_mut().unwrap();
        let no_data = payload.is_empty() && data.is_empty();

        match op {
            READ | WRITE => *status = self.transfer(op, sector, payload, data)?,
            FLUSH if no_data => {
                self.flush()?;
                self.flushes += 1;
            }
            APPLE_BARRIER if no_data => {
                // The disk's single queue waits for this sync before processing later writes.
                self.flush()?;
                self.barriers += 1;

                if self.verbose && self.barriers == 1 {
                    eprintln!("VMApple | {} first Apple write barrier completed", self.name);
                }
            }
            GET_ID if data.len() == 20 => data[..self.name.len()].copy_from_slice(self.name.as_bytes()),
            _ => {
                self.unsupported += 1;

                if self.verbose && self.unsupported == 1 {
                    eprintln!(
                        "VMApple | {} unsupported block request op={op:#x} readable={} writable={}",
                        self.name, chain.readable, chain.writable
                    );
                }

                *status = UNSUPPORTED;
            }
        }

        chain.write(dma, &reply)
    }

    fn transfer(&mut self, op: u32, sector: u64, payload: &[u8], data: &mut [u8]) -> Result<u8> {
        let len = match op {
            READ if payload.is_empty() => data.len(),
            WRITE if data.is_empty() => payload.len(),
            _ => return Ok(IO_ERROR),
        };
        let Some(offset) = self.offset(sector, len) else {
            return Ok(IO_ERROR);
        };

        // The shared disk's totals also include firmware I/O through BDIF.
        let (seen, operation) = if op == READ {
            (&mut self.seen_virtio_read, "read")
        } else {
            (&mut self.seen_virtio_write, "write")
        };
        if self.verbose && !*seen {
            eprintln!(
                "VMApple | VirtIO {} {operation} sector={sector} bytes={len}",
                self.name
            );
        }

        *seen = true;
        self.file.seek(SeekFrom::Start(offset))?;
        if op == READ {
            self.file.read_exact(data)?;
            self.reads += 1;
        } else {
            self.write(payload)?;
        }
        Ok(0)
    }
}
