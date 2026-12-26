//! VMApple v2 boot path. AVPBooter scans AUX, then probes USB restore
//! media on a blank machine. Stop at that device boundary. The embedded
//! CI guest continues through the status check to PSCI shutdown.
mod xnu;

use super::{
    Board, Boot, Cache, PAGE, Target, Vp,
    board::{BDIF, RESET, ROM_SIZE},
};
use crate::Report;
use anyhow::{Context, Result, bail, ensure};
use guestmem::GuestMemory;
use sparse_mmap::alloc::{Allocation, SharedMem};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::Duration;

pub(super) use xnu::booted;
pub use xnu::xnu;

pub(super) const PROBE_TIMEOUT: Duration = Duration::from_secs(90);
const RAM: usize = 4 << 30;
const AUX_SIZE: u64 = 32 << 20;
const ROOT_SIZE: u64 = 64 << 30;
const DISKS: [(&str, u64); 2] = [("root.img", ROOT_SIZE), ("aux.img", AUX_SIZE)];
const SECTOR_SIZE: u64 = 512;
const MAX_REQUEST: usize = 8 << 20;

pub(super) struct Devices {
    pub board: Board,
    identity: u64,
    disks: [Option<File>; DISKS.len()],
    buffer: Vec<u8>,
    verbose: bool,
    pub(super) config_read: bool,
    reads: u64,
    pub(super) test: bool,
    pac_ids: [u64; 2],
    usb_probe: bool,
}

impl Vp {
    // VMApple CPU calls from osfmk/arm64/hv_hvc.h. Keys live for this boot.
    pub(super) fn apple_hvc(&mut self, call: u32) -> Result<()> {
        let dev = self.boot.target.apple()?;
        match call {
            0xc1000000 => {
                let random = || {
                    getrandom::u64().map_err(|err| anyhow::anyhow!("VMApple PAC initialization: {err}"))
                };
                for id in [0xc108, 0xc10a, 0xc110, 0xc112, 0xc118] {
                    self.regs.insert(id, random()?);
                    self.regs.insert(id + 1, random()?);
                }
                dev.pac_ids = [random()?, random()?];
            }
            0xc1000001 => self.frame.x[2..4].copy_from_slice(&dev.pac_ids),
            0xc10000f0 => {} // NOP
            _ => unreachable!(),
        }
        self.frame.x[0] = 0;
        Ok(())
    }
}

impl Devices {
    fn new(size: usize, identity: u64, verbose: bool) -> Self {
        Self {
            board: Board::apple(size),
            identity,
            disks: [None, None],
            buffer: Vec::new(),
            verbose,
            config_read: false,
            reads: 0,
            test: false,
            pac_ids: [0; 2],
            usb_probe: false,
        }
    }

    fn start(self, rom: &[u8]) -> Result<Report> {
        let ram = self.memory(rom)?;
        let verbose = self.verbose;
        super::boot(
            ram,
            Boot {
                target: Target::Apple(Box::new(self)),
                pc: RESET,
                arg: 0,
                verbose,
            },
        )
    }

    fn memory(&self, rom: &[u8]) -> Result<GuestMemory> {
        ensure!(
            (4..=ROM_SIZE).contains(&rom.len()) && rom.len().is_multiple_of(4),
            "expected a raw ARM64 firmware image (4 bytes to 1 MiB)"
        );
        let ram = self.allocate()?;
        ram.write_at(self.board.size as u64, rom)?;
        Ok(ram)
    }

    fn allocate(&self) -> Result<GuestMemory> {
        let alloc = Allocation::new(self.board.allocation()).context("allocate VMApple memory")?;
        let ram = GuestMemory::new("VMApple", SharedMem::new(alloc));
        let mut cfg = [0u8; 0x600];
        // VMApple v2. One CPU with affinity 0, normal boot, fresh boot seed.
        // 128 u32 affinity entries at 0x100 precede 512 bytes of scratch RAM.
        for (offset, value) in [
            (0, 2u32),
            (4, 1),
            (8, 1),
            (12, 1),
            (16, 32),
            (44, 1),
            (48, 1),
            (0x580, 1),
        ] {
            cfg[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        cfg[24..32].copy_from_slice(&self.identity.to_le_bytes());
        cfg[32..40].copy_from_slice(&(self.board.size as u64).to_le_bytes());
        getrandom::fill(&mut cfg[56..60]).map_err(|e| anyhow::anyhow!("VMApple seed: {e}"))?;
        let serial = format!("VM{:010X}", self.identity & 0xffffffffff);
        for (offset, value) in [
            (0x500, serial.as_str()),
            (0x520, "D/A"),
            (0x540, "VM0001"),
            (0x584, "Apple M1 (Virtual)"),
        ] {
            cfg[offset..offset + value.len()].copy_from_slice(value.as_bytes());
        }
        ram.write_at((self.board.size + ROM_SIZE) as u64, &cfg)?;
        Ok(ram)
    }

    pub fn record_config_read(&mut self, pa: u64) {
        if !self.config_read && self.verbose {
            eprintln!("VMApple | configuration read at {pa:#x}");
        }
        self.config_read = true;
    }

    pub fn probed(&self) -> bool {
        self.config_read && self.reads > 0 && self.usb_probe
    }

    pub fn complete(&self) -> bool {
        !self.test && self.probed()
    }

    pub fn summary(&self) {
        if self.verbose {
            eprintln!(
                "VMApple | configuration read={}, boot reads={}, USB probed={}",
                self.config_read, self.reads, self.usb_probe
            );
        }
    }

    pub fn access(
        &mut self,
        ram: &GuestMemory,
        cache: &mut Cache,
        pa: u64,
        bytes: &mut [u8],
        load: bool,
    ) -> Result<()> {
        ensure!(
            matches!(bytes.len(), 1 | 2 | 4 | 8) && pa.is_multiple_of(bytes.len() as u64),
            "invalid BDIF register width or alignment at {pa:#x}"
        );
        let index = ((pa - BDIF) >> 16) as usize;
        let reg = pa & 0xffff;
        // An empty AUX disk leads AVPBooter to enumerate USB restore media.
        if index == 16 && reg == 0 && load {
            self.usb_probe = self.config_read && self.reads > 0;
            if self.verbose {
                eprintln!("VMApple | USB status read at {pa:#x}");
            }
            bytes.fill(0);
            return Ok(());
        }
        ensure!(index < DISKS.len(), "unknown VMApple boot device at {pa:#x}");
        if load {
            let value: u64 = match reg {
                0 | 0x10 | 0x400 => 1,
                4 => 2,
                8 => 0x420,
                0x420 => DISKS[index].1 / SECTOR_SIZE,
                0x434 => 0,
                _ => bail!("unknown boot device read at {pa:#x}"),
            };
            bytes.copy_from_slice(&value.to_le_bytes()[..bytes.len()]);
        } else {
            let mut word = [0; 8];
            word[..bytes.len()].copy_from_slice(bytes);
            let value = u64::from_le_bytes(word);
            match reg {
                0x408 => self.request(ram, cache, index, value)?,
                0 | 4 | 0x10 | 0x400 | 0x404 => {}
                _ => bail!("unknown boot device write at {pa:#x} value={value:#x}"),
            }
        }
        Ok(())
    }

    fn request(
        &mut self,
        ram: &GuestMemory,
        cache: &mut Cache,
        index: usize,
        address: u64,
    ) -> Result<()> {
        // BDIF issues three little-endian descriptors in guest DRAM.
        let ptr = |pa, len| {
            self.board
                .ram(pa, len)
                .with_context(|| format!("invalid BDIF DMA {pa:#x} + {len}"))
        };
        let base = ptr(address, 48)?;
        let field = |n| ram.read_plain::<u64>(base + n);
        let size = |n| ram.read_plain::<u32>(base + n);
        let result = field(32)?;
        let status = ptr(result, 1)?;
        ensure!(
            size(40)? == 1 && size(8)? == 16,
            "invalid BDIF descriptor sizes"
        );
        let sector = ptr(field(0)?, 16)?;
        let offset = u64::from(ram.read_plain::<u32>(sector + 8)?) * SECTOR_SIZE;
        let data = field(16)?;
        let len = size(24)? as usize;
        let flags = size(28)?;
        let target = ptr(data, len)?;
        let capacity = DISKS[index].1;
        ensure!(
            (1..=MAX_REQUEST).contains(&len) && offset + len as u64 <= capacity,
            "invalid boot transfer offset={offset:#x} size={len}"
        );
        let device = if index == 0 { "root" } else { "AUX" };
        let status_byte = match flags {
            0x30001 => {
                self.buffer.resize(len, 0);
                if let Some(file) = &mut self.disks[index] {
                    file.seek(SeekFrom::Start(offset))?;
                    file.read_exact(&mut self.buffer)?;
                } else {
                    // A missing disk must not expose bytes from the previous transfer.
                    self.buffer.fill(0);
                }
                for page in data / PAGE..=(data + len as u64 - 1) / PAGE {
                    cache.written(page * PAGE);
                }
                ram.write_at(target, &self.buffer)?;
                if self.verbose && (self.reads < 2 || self.reads.is_multiple_of(1024)) {
                    eprintln!(
                        "VMApple | {device} read offset={offset:#x} bytes={len} DMA={data:#x}"
                    );
                }
                self.reads += 1;
                0u8
            }
            0x10001 => 1, // Disks are read-only during the probe.
            _ => bail!("unknown BDIF operation {flags:#x}"),
        };
        cache.written(result);
        ram.write_plain(status, &status_byte)?;
        Ok(())
    }
}

pub fn firmware(path: &Path, dir: &Path, verbose: bool) -> Result<()> {
    let mut rom = Vec::new();
    File::open(path)
        .with_context(|| path.display().to_string())?
        .take(ROM_SIZE as u64 + 1)
        .read_to_end(&mut rom)?;
    let mut identity = String::with_capacity(18);
    File::open(dir.join("ecid"))?
        .take(18)
        .read_to_string(&mut identity)?;
    let identity = identity.trim();
    ensure!(
        identity.len() == 16 && identity.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid VMApple ECID"
    );
    let mut devices = Devices::new(RAM, u64::from_str_radix(identity, 16)?, verbose);

    for (index, (name, size)) in DISKS.into_iter().enumerate() {
        let path = dir.join(name);
        if index == 0 && !path.try_exists()? {
            continue;
        }

        let file = File::open(&path)?;
        let info = file.metadata()?;
        ensure!(
            info.is_file() && info.len() == size,
            "invalid {name}, expected {size} bytes"
        );
        devices.disks[index] = Some(file);
    }

    if verbose {
        eprintln!(
            "VMApple | reset PC={RESET:#x}, ROM={} bytes, RAM at {:#x}",
            rom.len(),
            devices.board.base
        );
    }

    devices.start(&rom)?;
    println!("VMApple firmware probe passed | boot storage read, USB restore probe reached");
    Ok(())
}

pub(super) fn check(verbose: bool) -> Result<()> {
    let mut devices = Devices::new(8 << 20, 1, verbose);
    devices.test = true;
    let report = devices.start(include_bytes!(concat!(env!("OUT_DIR"), "/apple.bin")))?;
    ensure!(report.serial == "PASS\n", "invalid VMApple test output");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::{Access, board::CFG};

    #[test]
    fn disk_requests_are_confined_to_ram_and_read_only() {
        let mut devices = Devices::new(1 << 20, 7, false);
        let ram = devices.memory(&[0; 4]).unwrap();
        let base = devices.board.base;
        let mut cache = Cache::default();
        for (off, value) in [
            (0, base + 64),
            (8, 16),
            (16, base + 512),
            (24, 512 | (0x10001 << 32)),
            (32, base + 80),
            (40, 1),
        ] {
            ram.write_plain(off, &value).unwrap();
        }
        devices.request(&ram, &mut cache, 1, base).unwrap();
        assert_eq!(ram.read_plain::<u8>(80).unwrap(), 1);
        assert_eq!(devices.reads, 0);

        ram.write_plain(24, &(512u64 | (0x30001 << 32))).unwrap();
        for ptr in [RESET, CFG, BDIF, base + (1 << 20) - 1, u64::MAX] {
            ram.write_plain(16, &ptr).unwrap();
            assert!(devices.request(&ram, &mut cache, 1, base).is_err());
        }
        ram.write_plain(16, &(base + 512)).unwrap();
        ram.write_plain(72, &u32::MAX).unwrap();
        assert!(devices.request(&ram, &mut cache, 1, base).is_err());
        ram.write_plain(72, &0u32).unwrap();
        ram.write_plain(32, &RESET).unwrap();
        assert!(devices.request(&ram, &mut cache, 1, base).is_err());
        assert_eq!(devices.reads, 0);

        ram.write_plain(32, &(base + 80)).unwrap();
        devices.buffer.resize(512, 0xff);
        ram.write_plain(512, &u64::MAX).unwrap();
        devices.request(&ram, &mut cache, 0, base).unwrap();
        assert_eq!(ram.read_plain::<u64>(512).unwrap(), 0);
        assert_eq!(devices.reads, 1);
    }

    #[test]
    fn physical_map_separates_rom_config_and_ram() {
        let devices = Devices::new(1 << 20, 0x9876, false);
        let ram = devices.memory(&[1, 2, 3, 4]).unwrap();
        let map = devices.board;
        assert!(map.offset(RESET, 4, Access::Write).is_none());
        assert!(map.offset(CFG, 4, Access::Fetch).is_none());
        assert!(
            map.offset(RESET + ROM_SIZE as u64 - 1, 2, Access::Read)
                .is_none()
        );
        assert!(map.ram(u64::MAX, 8).is_none());
        assert!(map.ram(map.base + map.size as u64, 1).is_none());
        let addr = map.offset(CFG + 24, 8, Access::Read).unwrap();
        assert_eq!(ram.read_plain::<u64>(addr).unwrap(), 0x9876);
        let addr = map.offset(RESET, 4, Access::Fetch).unwrap();
        assert_eq!(ram.read_plain::<u32>(addr).unwrap(), 0x04030201);
    }
}
