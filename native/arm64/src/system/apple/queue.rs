//! Single-VP split rings. Complete DMA synchronously between translated blocks.
//! Validate every range before doing I/O, including the completion ring.
use super::{Board, Cache, MAX_REQUEST, store};
use anyhow::{Context, Result, ensure};
use guestmem::GuestMemory;

pub(super) const MAX_QUEUE: u16 = 256;
const NEXT: u16 = 1;
const WRITE: u16 = 2;

pub(super) struct Dma<'a> {
    pub board: Board,
    pub ram: &'a GuestMemory,
    pub cache: &'a mut Cache,
}

impl Dma<'_> {
    fn offset(&self, pa: u64, size: usize) -> Result<u64> {
        self.board
            .ram(pa, size)
            .context("VirtIO transfer outside RAM")
    }

    fn fetch<const N: usize>(&self, pa: u64) -> Result<[u8; N]> {
        let mut data = [0; N];
        self.ram.read_at(self.offset(pa, N)?, &mut data)?;
        Ok(data)
    }

    fn store(&mut self, pa: u64, data: &[u8]) -> Result<()> {
        let offset = self.offset(pa, data.len())?;
        store(self.ram, self.cache, pa, offset, data)
    }
}

struct Segment {
    pa: u64,
    len: usize,
}

#[derive(Default)]
pub(super) struct Chain {
    pub head: u16,
    input: Vec<Segment>,
    output: Vec<Segment>,
    pub readable: usize,
    pub writable: usize,
}

impl Chain {
    // Only read a recycled buffer once the guest has reposted its descriptor.
    // The address and length of each prefix fragment must still match.
    pub fn prefix_layout(&self, mut size: usize) -> Vec<(u64, usize)> {
        let mut layout = Vec::new();
        for seg in &self.output {
            if size == 0 {
                break;
            }
            let n = seg.len.min(size);
            layout.push((seg.pa, n));
            size -= n;
        }
        layout
    }

    pub fn read_prefix(&self, dma: &Dma<'_>, mut bytes: &mut [u8]) -> Result<()> {
        for seg in &self.output {
            if bytes.is_empty() {
                break;
            }
            let (part, rest) = bytes.split_at_mut(seg.len.min(bytes.len()));
            dma.ram.read_at(dma.offset(seg.pa, part.len())?, part)?;
            bytes = rest;
        }
        ensure!(bytes.is_empty(), "short RX prefix");
        Ok(())
    }

    // Check exactly the bytes just written before publishing a SYN-ACK.
    // No guest addresses or packet data leave the device model.
    pub fn matches_written(&self, dma: &Dma<'_>, mut expected: &[u8]) -> Result<bool> {
        let mut buf = [0u8; 256];
        for segment in &self.output {
            if expected.is_empty() {
                break;
            }
            let size = expected.len().min(segment.len);
            let mut off = dma.offset(segment.pa, size)?;
            for chunk in expected[..size].chunks(buf.len()) {
                dma.ram.read_at(off, &mut buf[..chunk.len()])?;
                if chunk != &buf[..chunk.len()] {
                    return Ok(false);
                }
                off += chunk.len() as u64;
            }
            expected = &expected[size..];
        }
        Ok(expected.is_empty())
    }

    pub fn read(&self, dma: &Dma<'_>) -> Result<Vec<u8>> {
        let mut data = vec![0; self.readable];
        let mut rest = &mut data[..];
        for segment in &self.input {
            let (dst, tail) = rest.split_at_mut(segment.len);
            dma.ram.read_at(dma.offset(segment.pa, segment.len)?, dst)?;
            rest = tail;
        }
        Ok(data)
    }

    pub fn write(&self, dma: &mut Dma<'_>, mut data: &[u8]) -> Result<u32> {
        ensure!(
            data.len() <= self.writable,
            "VirtIO response exceeds guest buffer"
        );
        let count = data.len();
        for segment in &self.output {
            if data.is_empty() {
                break;
            }
            let (chunk, rest) = data.split_at(data.len().min(segment.len));
            dma.store(segment.pa, chunk)?;
            data = rest;
        }
        Ok(count as u32)
    }
}

#[derive(Default)]
pub(super) struct Queue {
    pub size: u16,
    pub enabled: bool,
    pub desc: u64,
    pub avail: u64,
    pub used: u64,
    cursor: u16,
    chain: Chain,
}

impl Queue {
    pub fn new() -> Self {
        Self {
            size: MAX_QUEUE,
            ..Self::default()
        }
    }

    // avail.idx and the device cursor, without touching descriptors or flags.
    pub(super) fn indices(&self, dma: &Dma<'_>) -> Option<(u16, u16)> {
        if !self.enabled || self.avail % 2 != 0 {
            return None;
        }
        let bytes = dma.fetch(self.avail.checked_add(2)?).ok()?;
        Some((u16::from_le_bytes(bytes), self.cursor))
    }

    pub(super) fn consumed(&self) -> u16 {
        self.cursor
    }

    fn load_chain(&mut self, dma: &Dma<'_>, mut index: u16) -> Result<()> {
        // Synchronous completion lets each queue reuse its descriptor buffers.
        let chain = &mut self.chain;
        chain.head = index;
        chain.input.clear();
        chain.output.clear();
        chain.readable = 0;
        chain.writable = 0;

        for _ in 0..self.size {
            ensure!(index < self.size, "invalid VirtIO descriptor index");
            let desc = dma.fetch::<16>(self.desc + 16 * u64::from(index))?;
            let pa = u64::from_le_bytes(desc[..8].try_into()?);
            let len = u32::from_le_bytes(desc[8..12].try_into()?) as usize;
            let flags = u16::from_le_bytes(desc[12..14].try_into()?);
            ensure!(
                flags & !(NEXT | WRITE) == 0,
                "unsupported VirtIO descriptor flags"
            );
            ensure!(
                chain.readable + chain.writable + len <= MAX_REQUEST + 32,
                "oversize VirtIO request"
            );
            dma.offset(pa, len)?;
            if flags & WRITE != 0 {
                chain.writable += len;
                chain.output.push(Segment { pa, len });
            } else {
                ensure!(chain.output.is_empty(), "misordered VirtIO descriptors");
                chain.readable += len;
                chain.input.push(Segment { pa, len });
            }
            if flags & NEXT == 0 {
                return Ok(());
            }
            index = u16::from_le_bytes(desc[14..].try_into()?);
        }
        anyhow::bail!("cyclic VirtIO descriptor chain")
    }

    pub fn drain(
        &mut self,
        dma: &mut Dma<'_>,
        mut handle: impl FnMut(&mut Dma<'_>, &Chain) -> Result<Option<u32>>,
    ) -> Result<bool> {
        if !self.enabled {
            return Ok(false);
        }
        let depth = usize::from(self.size);
        ensure!(
            depth.is_power_of_two() && self.size <= MAX_QUEUE,
            "invalid VirtIO queue depth"
        );
        ensure!(
            self.desc % 16 == 0 && self.avail % 2 == 0 && self.used % 4 == 0,
            "unaligned VirtIO queue"
        );
        dma.offset(self.desc, 16 * depth)?;
        dma.offset(self.avail, 4 + 2 * depth)?;
        dma.offset(self.used, 4 + 8 * depth)?;
        let avail = u16::from_le_bytes(dma.fetch(self.avail + 2)?);
        ensure!(
            avail.wrapping_sub(self.cursor) <= self.size,
            "VirtIO queue overrun"
        );
        let start = self.cursor;
        while self.cursor != avail {
            let slot = u64::from(self.cursor % self.size);
            let head = u16::from_le_bytes(dma.fetch(self.avail + 4 + 2 * slot)?);
            self.load_chain(dma, head)?;
            let Some(len) = handle(dma, &self.chain)? else {
                break;
            };
            let entry = u64::from(head) | u64::from(len) << 32;
            dma.store(self.used + 4 + slot * 8, &entry.to_le_bytes())?;
            self.cursor = self.cursor.wrapping_add(1);
            dma.store(self.used + 2, &self.cursor.to_le_bytes())?;
        }
        Ok(start != self.cursor && u16::from_le_bytes(dma.fetch(self.avail)?) & 1 == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{DISKS, Devices, block::Disk};
    use super::*;
    use std::fs;

    fn queue(base: u64) -> Queue {
        Queue {
            enabled: true,
            size: 8,
            desc: base,
            avail: base + 256,
            used: base + 512,
            ..Queue::default()
        }
    }

    fn descriptor(dma: &mut Dma<'_>, index: u16, offset: u64, len: u32, flags: u16, next: u16) {
        let pa = dma.board.base;
        let mut d = [0; 16];
        d[..8].copy_from_slice(&(pa + offset).to_le_bytes());
        d[8..12].copy_from_slice(&len.to_le_bytes());
        d[12..14].copy_from_slice(&flags.to_le_bytes());
        d[14..].copy_from_slice(&next.to_le_bytes());
        dma.store(pa + 16 * u64::from(index), &d).unwrap();
    }

    #[test]
    fn rx_readback_checks_all_output_segments() {
        let dev = Devices::new(1 << 20, 7, false);
        let ram = dev.memory(&[0; 4]).unwrap();
        let base = dev.board.base;
        let mut dma = Dma {
            board: dev.board,
            ram: &ram,
            cache: &mut Cache::default(),
        };
        let chain = Chain {
            output: vec![
                Segment {
                    pa: base + 8192,
                    len: 12,
                },
                Segment {
                    pa: base + 16384,
                    len: 512,
                },
            ],
            writable: 524,
            ..Default::default()
        };
        let data = [42; 420];
        chain.write(&mut dma, &data).unwrap();
        assert!(chain.matches_written(&dma, &data).unwrap());
        assert!(!chain.matches_written(&dma, &[42; 525]).unwrap());
        dma.store(base + 16384 + 407, &[0]).unwrap();
        assert!(!chain.matches_written(&dma, &data).unwrap());
    }

    #[test]
    fn keyboard_power_report_survives_queue_starvation() {
        use super::super::input::{Input, PreviewInput};
        let dev = Devices::new(1 << 20, 7, false);
        let ram = dev.memory(&[0; 4]).unwrap();
        let base = dev.board.base;
        let mut dma = Dma {
            board: dev.board,
            ram: &ram,
            cache: &mut Cache::default(),
        };
        let mut queues = [queue(base), Queue::new()];
        let source = PreviewInput::new(Default::default());
        let mut keyboard = Input::new(&source, false);
        keyboard.power(true);
        assert!(!keyboard.service(&mut dma, &mut queues, false).unwrap());
        for i in 0..4u16 {
            descriptor(&mut dma, i, 1024 + 8 * u64::from(i), 8, WRITE, 0);
            dma.store(base + 260 + u64::from(i) * 2, &i.to_le_bytes())
                .unwrap();
        }
        for (n, pressed) in [(2u16, 1u8), (4, 0)] {
            keyboard.power(pressed != 0);
            dma.store(base + 258, &n.to_le_bytes()).unwrap();
            assert!(keyboard.service(&mut dma, &mut queues, false).unwrap());
            let report = base + 1024 + 8 * u64::from(n - 2);
            assert_eq!(
                dma.fetch::<8>(report).unwrap(),
                [1, 0, 116, 0, pressed, 0, 0, 0]
            );
            assert_eq!(dma.fetch::<8>(report + 8).unwrap(), [0; 8]);
            assert_eq!(dma.fetch::<2>(base + 514).unwrap(), n.to_le_bytes());
        }
    }
    #[test]
    fn ring_rejects_bad_dma_and_cycles_before_io() {
        let dev = Devices::new(1 << 20, 7, false);
        let ram = dev.memory(&[0; 4]).unwrap();
        let base = dev.board.base;
        let mut dma = Dma {
            board: dev.board,
            ram: &ram,
            cache: &mut Cache::default(),
        };
        let mut q = queue(base);
        let check = |dma: &mut Dma<'_>, q: &mut Queue| {
            assert!(
                q.drain(dma, |_, _| panic!("invalid chain processed"))
                    .is_err()
            );
            assert_eq!(q.cursor, 0);
        };
        dma.store(q.avail + 2, &1u16.to_le_bytes()).unwrap();
        for (off, len, flags, next) in [
            (0, 16, 1, 0),
            (0, 16, 1, 8),
            (0, 16, 4, 0),
            (0, u32::MAX, 0, 0),
            ((1 << 20) - 1, 2, 0, 0),
        ] {
            descriptor(&mut dma, 0, off, len, flags, next);
            check(&mut dma, &mut q);
        }
        descriptor(&mut dma, 0, 1024, 16, 0, 0);
        dma.store(q.avail + 2, &9u16.to_le_bytes()).unwrap();
        check(&mut dma, &mut q);
        dma.store(q.avail + 2, &1u16.to_le_bytes()).unwrap();
        q.used = u64::MAX - 3;
        check(&mut dma, &mut q);
    }

    #[test]
    fn split_ring_disk_round_trip_barrier_flush_bounds_and_wrap() {
        let dir =
            std::env::temp_dir().join(format!("mago-disk-{:016x}", getrandom::u64().unwrap()));
        fs::create_dir(&dir).unwrap();
        let (name, size) = DISKS[1];
        let path = dir.join(name);
        fs::File::create_new(&path).unwrap().set_len(size).unwrap();
        let mut disk = Disk::open(&dir, 1, false, None).unwrap();
        assert!(Disk::open(&dir, 1, false, None).is_err());
        let dev = Devices::new(1 << 20, 7, false);
        let ram = dev.memory(&[0; 4]).unwrap();
        let base = dev.board.base;
        let mut dma = Dma {
            board: dev.board,
            ram: &ram,
            cache: &mut Cache::default(),
        };
        let mut q = queue(base);
        q.cursor = u16::MAX;

        let readable = Some(NEXT);
        let writable = Some(NEXT | WRITE);

        for (op, sector, data_flags, status) in [
            (1u32, 1u64, readable, 0),
            (0x10000, 0, None, 0), // Apple write barrier
            (0, 1, writable, 0),
            (4, 0, None, 0),
            (1, size / 512, readable, 1),
            (0, u64::MAX, writable, 1),
            (4, 0, readable, 2),
            (4, 0, writable, 2),
            (0x10000, 0, readable, 2),
            (0x10000, 0, writable, 2),
            (0x10001, 0, None, 2), // unknown vendor command
            (99, 0, writable, 2),
        ] {
            let next = if data_flags.is_some() { 1 } else { 3 };
            descriptor(&mut dma, 0, 1024, 16, NEXT, next);
            if let Some(flags) = data_flags {
                descriptor(&mut dma, 1, 2048, 200, flags, 2);
                descriptor(&mut dma, 2, 2248, 312, flags, 3);
            }
            descriptor(&mut dma, 3, 3000, 1, WRITE, 0);

            dma.store(base + 1024, &op.to_le_bytes()).unwrap();
            dma.store(base + 1032, &sector.to_le_bytes()).unwrap();
            dma.store(base + 2048, &[if op == 1 { 77 } else { 0 }; 512])
                .unwrap();
            dma.store(base + 3000, &[255]).unwrap();

            let slot = u64::from(q.cursor % q.size);
            let end = q.cursor.wrapping_add(1);
            dma.store(q.avail + 2, &end.to_le_bytes()).unwrap();
            assert!(
                q.drain(&mut dma, |d, c| disk.request(d, c).map(Some))
                    .unwrap()
            );

            let used = q.used + 4 + slot * 8;
            let used_len = if data_flags == writable { 513u32 } else { 1 };
            assert_eq!(dma.fetch::<2>(q.used + 2).unwrap(), end.to_le_bytes());
            assert_eq!(dma.fetch::<1>(base + 3000).unwrap(), [status], "op={op:#x}");
            assert_eq!(dma.fetch::<4>(used + 4).unwrap(), used_len.to_le_bytes());

            if op == 0 && status == 0 {
                assert_eq!(dma.fetch::<512>(base + 2048).unwrap(), [77; 512]);
            }
        }

        assert_eq!((disk.reads, disk.writes), (1, 1));
        assert_eq!((disk.flushes, disk.barriers, disk.unsupported), (1, 1, 6));
        drop(disk);
        assert_eq!(fs::metadata(&path).unwrap().len(), size);
        fs::remove_file(path).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
