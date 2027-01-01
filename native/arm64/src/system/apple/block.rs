//! VMApple VirtIO storage. AUX and system are independent, fixed-size
//! sparse images. No pass-through, discard, or implicit image growth.
use super::{
    AUX_NVRAM_OFFSET, DISKS, MAX_REQUEST, SECTOR_SIZE,
    queue::{Chain, Dma},
};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::{Arc, Mutex};

const READ: u32 = 0;
const WRITE: u32 = 1;
const FLUSH: u32 = 4;
const GET_ID: u32 = 8;
const APPLE_BARRIER: u32 = 0x10000;

const IO_ERROR: u8 = 1;
const UNSUPPORTED: u8 = 2;
const MAX_OVERLAY_SECTORS: usize = (128 << 20) / SECTOR_SIZE as usize;

// Only populated for --try-macos. Keep sector writes across PSCI resets
// without ever opening the backing images for writing.
type Sector = Box<[u8; SECTOR_SIZE as usize]>;

#[derive(Clone, Default)]
pub(super) struct Overlay(Arc<Mutex<BTreeMap<u64, Sector>>>);

impl Overlay {
    pub fn write(&self, offset: u64, data: &[u8]) -> Result<()> {
        ensure!(
            offset.is_multiple_of(SECTOR_SIZE) && data.len().is_multiple_of(SECTOR_SIZE as usize),
            "unaligned trial disk write"
        );
        let mut sectors = self.0.lock().unwrap();
        let first = offset / SECTOR_SIZE;
        let count = data.len() / SECTOR_SIZE as usize;
        if sectors.len() + count > MAX_OVERLAY_SECTORS {
            let replaced = sectors.range(first..first + count as u64).count();
            ensure!(
                sectors.len() + count - replaced <= MAX_OVERLAY_SECTORS,
                "trial overlay full (128 MiB per disk), stopping before write"
            );
        }

        for (index, chunk) in data.chunks_exact(SECTOR_SIZE as usize).enumerate() {
            sectors.insert(first + index as u64, Box::new(chunk.try_into()?));
        }
        Ok(())
    }

    // Emit only the final iSC overlay to the private supervisor pipe.
    // The guest console on disk boots is exclusively on stderr.
    pub fn send_isc(&self, start: u64, end: u64, mut out: impl Write) -> Result<()> {
        ensure!(
            start < end && start % SECTOR_SIZE == 0 && end % SECTOR_SIZE == 0,
            "invalid iSC range"
        );
        let sectors = self.0.lock().unwrap();
        let range = start / SECTOR_SIZE..end / SECTOR_SIZE;
        out.write_all(b"MAGOiSC1")?;
        out.write_all(&(sectors.range(range.clone()).count() as u64).to_le_bytes())?;
        for (&idx, data) in sectors.range(range) {
            out.write_all(&(idx * SECTOR_SIZE).to_le_bytes())?;
            out.write_all(&data[..])?;
        }
        out.flush()?;
        Ok(())
    }

    fn apply(&self, offset: u64, data: &mut [u8]) {
        let end = offset + data.len() as u64;
        let sectors = self.0.lock().unwrap();
        for (&index, sector) in sectors.range(offset / SECTOR_SIZE..end.div_ceil(SECTOR_SIZE)) {
            let sector_start = index * SECTOR_SIZE;
            let start = offset.max(sector_start);
            let end = end.min(sector_start + SECTOR_SIZE);
            let source = &sector[(start - sector_start) as usize..(end - sector_start) as usize];
            data[(start - offset) as usize..(end - offset) as usize].copy_from_slice(source);
        }
    }
}

pub(super) struct Disk {
    overlay: Option<Overlay>,
    file: File,
    pub name: &'static str,
    pub config: [u8; 96],
    capacity: u64,
    pub reads: u64,
    pub writes: u64,
    pub written_bytes: u64,
    pub service_us: [u64; 3],
    pub peak_us: u64,
    pub slow: u64,
    pub flushes: u64,
    pub barriers: u64,
    pub unsupported: u64,
    seen_virtio_read: bool,
    seen_virtio_write: bool,
    verbose: bool,
}

impl Disk {
    pub fn open(dir: &Path, index: usize, verbose: bool, overlay: Option<Overlay>) -> Result<Self> {
        let (name, capacity) = DISKS[index];
        let path = dir.join(name);
        let file = File::options()
            .read(true)
            .write(overlay.is_none())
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
            overlay,
            file,
            name,
            capacity,
            config,
            reads: 0,
            writes: 0,
            written_bytes: 0,
            service_us: [0; 3],
            peak_us: 0,
            slow: 0,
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
        if write {
            self.write(offset, buf)
        } else {
            self.read_transfer(offset, buf)
        }
    }

    fn read_transfer(&mut self, offset: u64, data: &mut [u8]) -> Result<()> {
        self.read(offset, data)?;
        self.reads += 1;
        Ok(())
    }

    fn read(&mut self, offset: u64, data: &mut [u8]) -> Result<()> {
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.read_exact(data)?;
        if let Some(overlay) = &self.overlay {
            overlay.apply(offset, data);
        }
        Ok(())
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<()> {
        if let Some(overlay) = &self.overlay {
            overlay.write(offset, data)?;
        } else {
            self.file.seek(SeekFrom::Start(offset))?;
            self.file.write_all(data)?;
        }
        self.written_bytes += data.len() as u64;
        self.writes += 1;
        Ok(())
    }

    pub fn read_nvram(&mut self, data: &mut [u8]) -> Result<()> {
        // VMApple AUX region 2, the bank written by AppleVirtIOUtilStorageDevice.
        self.read(AUX_NVRAM_OFFSET, data)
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
        if self.overlay.is_some() {
            return Ok(());
        }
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

        let start = std::time::Instant::now();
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
                    eprintln!(
                        "VMApple | {} first Apple write barrier completed",
                        self.name
                    );
                }
            }
            GET_ID if data.len() == 20 => {
                data[..self.name.len()].copy_from_slice(self.name.as_bytes())
            }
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

        let group = match op {
            READ => Some(0),
            WRITE => Some(1),
            FLUSH | APPLE_BARRIER if no_data => Some(2),
            _ => None,
        };
        if let Some(i) = group {
            let us = start.elapsed().as_micros() as u64;
            self.service_us[i] += us;
            self.peak_us = self.peak_us.max(us);
            self.slow += u64::from(us >= 10_000);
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
        if op == READ {
            self.read_transfer(offset, data)?;
        } else {
            self.write(offset, payload)?;
        }
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_final_isc_sectors_reach_private_pipe() {
        let o = Overlay::default();
        o.write(0, &[1; 2048]).unwrap();
        o.write(512, &[2; 512]).unwrap();
        let mut b = vec![];
        o.send_isc(512, 1024, &mut b).unwrap();
        assert_eq!(&b[..8], b"MAGOiSC1");
        assert_eq!(&b[8..16], &1u64.to_le_bytes());
        assert_eq!(&b[16..24], &512u64.to_le_bytes());
        assert_eq!(&b[24..], &[2; 512]);
    }

    #[test]
    fn trial_crosses_transport_and_reset_without_persisting() {
        let dir =
            std::env::temp_dir().join(format!("mago-trial-{:016x}", getrandom::u64().unwrap()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join(DISKS[1].0);
        File::create_new(&path)
            .unwrap()
            .set_len(DISKS[1].1)
            .unwrap();
        let overlay = Overlay::default();
        let offset = AUX_NVRAM_OFFSET;
        overlay.write(offset, &[1; 1024]).unwrap();
        let mut disk = Disk::open(&dir, 1, false, Some(overlay.clone())).unwrap();
        let mut buf = [0; 1024];
        disk.read_nvram(&mut buf).unwrap();
        assert_eq!(buf, [1; 1024]);
        disk.boot_io(offset, &mut [2; 512], true).unwrap();
        let mut read = [0; 512];
        assert_eq!(
            disk.transfer(READ, offset / 512, &[], &mut read).unwrap(),
            0
        );
        assert_eq!(read, [2; 512]);
        assert_eq!(
            disk.transfer(WRITE, offset / 512 + 1, &[3; 512], &mut [])
                .unwrap(),
            0
        );
        disk.flush().unwrap();
        assert!(disk.file.write_all(&[1]).is_err());
        drop(disk);
        let mut disk = Disk::open(&dir, 1, false, Some(overlay)).unwrap();
        let mut partial = [0; 4];
        disk.boot_io(offset + 510, &mut partial, false).unwrap();
        assert_eq!(partial, [2, 2, 3, 3]);
        assert!(disk.boot_io(offset, &mut [4; 10], true).is_err());
        drop(disk);
        let mut base = File::open(&path).unwrap();
        base.seek(SeekFrom::Start(offset)).unwrap();
        base.read_exact(&mut buf).unwrap();
        assert_eq!(buf, [0; 1024]);
        drop(base);
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }
}
