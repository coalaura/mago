use super::{Access, Fault, GICD_SIZE, GICR_SIZE, PAGE, UAO, Vp, apple::platform, board};
use crate::decode::{Memory, Op, Operand, ZERO, decode, memory_offset};
use anyhow::{Context, Result, bail, ensure};
use futures::FutureExt;
use guestmem::GuestMemory;
use virt::{VpIndex, io::CpuIo};

struct Transfer {
    va: u64,
    len: usize,
    load: bool,
    signed: bool,
    wide: bool,
    pair: Option<usize>,
    writeback: i32,
    exclusive: bool,
}

fn authenticated_load(w: u32) -> bool {
    w & 0xff200400 == 0xf8200400
}

pub(super) fn replicate(w: u32) -> bool {
    w & 0xbffff000 == 0x0d40c000 // LD1R
}

fn multiple(w: u32) -> bool {
    w & 0xbf200000 == 0x0c000000
}

// LD1..4 and ST1..4. LD1/ST1 transfer whole registers in sequence,
// while the other forms interleave elements of each register.
fn structure(w: u32) -> Result<(usize, usize, usize)> {
    let len = if w & (1 << 30) != 0 { 16 } else { 8 };
    let (regs, interleave) = match w >> 12 & 15 {
        7 => (1, false),
        10 => (2, false),
        6 => (3, false),
        2 => (4, false),
        8 => (2, true),
        4 => (3, true),
        0 => (4, true),
        _ => bail!("unsupported structure transfer"),
    };
    let width = if interleave { 1 << (w >> 10 & 3) } else { len };
    ensure!(!interleave || width < len, "invalid structure element size");
    Ok((len * regs, regs, width))
}

// LD1/ST1 single element, base register without writeback. Q:S:size
// gives the byte offset, except bit 10 selects D rather than S.
fn single_lane(w: u32) -> Option<(usize, usize)> {
    if w & 0xbfbf2000 != 0x0d000000 {
        return None;
    }
    let offset = (((w >> 30 & 1) << 3) | (w >> 10 & 7)) as usize;
    match (w >> 14 & 3, offset & 3) {
        (0, _) => Some((1, offset)),
        (1, 0 | 2) => Some((2, offset)),
        (2, 0) => Some((4, offset)),
        (2, 1) if offset & 4 == 0 => Some((8, offset & 8)),
        _ => None,
    }
}

pub(super) fn simd_memory(word: u32) -> Result<Memory> {
    let pair = word & 0x3e000000 == 0x2c000000;
    ensure!(
        pair || word & 0x3e000000 == 0x3c000000,
        "unsupported SIMD transfer"
    );

    // Pairs start at 32 bits. Single transfers use bit 23 for the 128-bit form.
    let scale = if pair {
        2 + (word >> 30)
    } else {
        (word >> 30) | ((word >> 21) & 4)
    };
    ensure!(scale <= 4, "reserved SIMD size");

    let size = 1 << scale;
    let (offset, writeback) = memory_offset(word, pair, size)?;
    Ok(Memory {
        load: word & (1 << 22) != 0,
        signed: false,
        size,
        offset,
        writeback,
        pair: pair.then_some((word >> 10 & 31) as usize),
    })
}

impl Vp {
    fn transfer(&mut self, w: u32) -> Result<Option<Transfer>> {
        let rn = (w >> 5 & 31) as usize;
        let base = self.frame.x[rn];

        // LDRAA/LDRAB authenticate the base before adding a signed, scaled
        // offset. Commit the authenticated address only after a successful load.
        if authenticated_load(w) {
            let update = w & 0x800 != 0;
            ensure!(
                !update || rn == 31 || rn != (w & 31) as usize,
                "overlapping LDRA writeback"
            );
            let address = self.authenticated_base(base, w & (1 << 23) != 0);
            let imm = ((w >> 12) & 511) as i64 - i64::from((w >> 22) & 1) * 512;
            return Ok(Some(Transfer {
                va: address.wrapping_add_signed(imm * 8),
                len: 8,
                load: true,
                signed: false,
                wide: true,
                pair: None,
                writeback: 0,
                exclusive: false,
            }));
        }
        let structure_transfer = |len, writeback| Transfer {
            va: base,
            len,
            load: w & (1 << 22) != 0,
            signed: false,
            wide: false,
            pair: None,
            writeback,
            exclusive: false,
        };
        if replicate(w) {
            return Ok(Some(structure_transfer(1 << (w >> 10 & 3), 0)));
        }
        if let Some((len, _)) = single_lane(w) {
            return Ok(Some(structure_transfer(len, 0)));
        }
        if multiple(w) {
            let (len, _, _) = structure(w)?;
            let writeback = if w & (1 << 23) != 0 {
                ensure!(w >> 16 & 31 == 31, "unsupported register increment");
                len as i32
            } else {
                ensure!(w >> 16 & 31 == 0, "invalid structure offset");
                0
            };
            return Ok(Some(structure_transfer(len, writeback)));
        }

        if w & 0x3b000000 == 0x18000000 {
            if w >> 30 == 3 {
                return Ok(None); // PRFM literal
            }

            let offset = (((w & !31) << 8) as i32 >> 11) as i64;
            return Ok(Some(Transfer {
                va: self.frame.pc.wrapping_add_signed(offset),
                len: if w & (1 << 26) != 0 {
                    4 << (w >> 30)
                } else if w >> 30 == 1 {
                    8
                } else {
                    4
                },
                load: true,
                signed: w >> 30 == 2,
                wide: w >> 30 != 0,
                pair: None,
                writeback: 0,
                exclusive: false,
            }));
        }

        if w & 0x3f000000 == 0x08000000 {
            // Baseline ARMv8 exclusive pairs, acquire/release and single
            // exclusive transfers. LSE is handled separately.
            let exclusive = w & (1 << 23) == 0;
            let load = w & (1 << 22) != 0;
            let pair = w & (1 << 21) != 0;
            ensure!(
                exclusive || !pair && w >> 16 & 31 == 31,
                "unsupported atomic encoding"
            );
            ensure!(!load || w >> 16 & 31 == 31, "unsupported compare and swap");
            return Ok(Some(Transfer {
                va: base,
                len: 1usize << (w >> 30),
                load,
                signed: false,
                wide: w >> 30 == 3,
                pair: pair.then_some((w >> 10 & 31) as usize),
                writeback: 0,
                exclusive,
            }));
        }

        if matches!(w & 0xffc00000, 0xf9800000 | 0xf8800000) {
            return Ok(None);
        }

        let (mem, wide) = if w & (1 << 26) != 0 {
            (simd_memory(w)?, false)
        } else {
            let inst = decode(w, self.frame.pc)?;
            let Op::Memory(mem) = inst.op else {
                bail!("unsupported transfer")
            };
            (mem, inst.wide)
        };

        let offset = match mem.offset {
            Operand::Immediate(value) => value,
            Operand::Extend {
                reg,
                bits,
                signed,
                amount,
            } => {
                let shift = 64 - bits;
                let value = if reg == ZERO { 0 } else { self.frame.x[reg] } << shift;
                let extended = if signed {
                    ((value as i64) >> shift) as u64
                } else {
                    value >> shift
                };
                extended << amount
            }
            _ => bail!("unexpected address mode"),
        };

        Ok(Some(Transfer {
            va: base.wrapping_add(offset),
            len: mem.size as usize,
            load: mem.load,
            signed: mem.signed,
            wide,
            pair: mem.pair,
            writeback: mem.writeback,
            exclusive: false,
        }))
    }

    pub(super) fn memory(
        &mut self,
        w: u32,
        ram: &GuestMemory,
        io: &impl CpuIo,
        poll: &mut impl FnMut(),
    ) -> Result<bool> {
        if super::atomic::is_atomic(w) {
            return self.atomic(w, ram);
        }
        // LDTR/STTR use EL0 permissions unless UAO overrides them.
        // Never install their translations into the EL1 fast path.
        let unprivileged = w & 0x3f200c00 == 0x38000800;
        let encoding = if unprivileged { w & !0x800 } else { w };
        let Some(transfer) = self.transfer(encoding)? else {
            return Ok(true);
        };

        let access = if transfer.load {
            Access::Read
        } else {
            Access::Write
        };
        let count = transfer.len * if transfer.pair.is_some() { 2 } else { 1 };
        let va = transfer.va;
        if transfer.exclusive && va & (count as u64 - 1) != 0 {
            self.abort(Fault {
                va,
                access,
                status: 0x21,
            })?;
            return Ok(false);
        }

        let first = count.min((PAGE - va % PAGE) as usize);
        let map = self.mmu.board;
        let user = self.user() || (unprivileged && self.pstate & UAO == 0);
        let mut spans = [
            (va, 0, first),
            (va.wrapping_add(first as u64), first, count - first),
        ];

        // Resolve both pages before committing a store or changing the base.
        for (addr, _, len) in &mut spans {
            if *len == 0 {
                continue;
            }

            let va = *addr;
            let pa = match self.mmu.walk(ram, va, user, access) {
                Ok(pa) => pa,
                Err(fault) => {
                    self.abort(fault)?;
                    return Ok(false);
                }
            };

            if map.offset(pa, *len, access).is_some() {
                if !unprivileged {
                    self.cache.fill_data(&self.mmu, va, pa, access);
                }
            } else if count != *len
                || transfer.exclusive
                || count > 8
                || !self.is_device(io, pa, *len)
            {
                if map.apple {
                    bail!("unmapped {access:?} VA={va:#x} PA={pa:#x} bytes={count}");
                }
                self.abort(Fault::external(va, access))?;
                return Ok(false);
            }

            *addr = pa;
        }

        if transfer.exclusive {
            if transfer.load {
                self.frame.exclusive_pa = spans[0].0;
                self.frame.exclusive_size = count;
            } else if std::mem::take(&mut self.frame.exclusive_size) != count
                || self.frame.exclusive_pa != spans[0].0
            {
                self.write(w >> 16 & 31, 1);
                return Ok(true);
            }
        }

        let vector = w & (1 << 26) != 0;
        let lane = single_lane(w);
        let offset = lane.map_or(0, |(_, offset)| offset);
        let mut buf = [0u8; 64];
        let regs = [Some(w & 31), transfer.pair.map(|reg| (reg as u32).min(31))];
        let multi = multiple(w);
        if !transfer.load {
            self.frame.exclusive_size = 0;

            if multi {
                self.structure_transfer(w, &mut buf, false)?;
            } else {
                for (dst, reg) in buf.chunks_mut(transfer.len).zip(regs.into_iter().flatten()) {
                    let value = if vector {
                        self.frame.vectors[reg as usize] >> (offset * 8)
                    } else {
                        u128::from(self.read(reg))
                    };
                    dst.copy_from_slice(&value.to_le_bytes()[..transfer.len]);
                }
            }
        }

        for (pa, start, len) in spans {
            if len == 0 {
                continue;
            }

            let bytes = &mut buf[start..start + len];
            if let Some(offset) = map.offset(pa, len, access) {
                if transfer.load {
                    if map.config(pa, len) {
                        self.boot.target.apple()?.record_config_read(pa);
                    }
                    ram.read_at(offset, bytes)?;
                } else {
                    self.invalidations += u64::from(self.cache.written(pa));
                    ram.write_at(offset, bytes)?;
                }
            } else if map.ctrr(pa, len) {
                self.record_mmio(pa);
                // Direct kernel entry has no firmware-programmed read-only regions.
                let value: u64 = match (pa - board::CTRR, len, transfer.load) {
                    (0, 4, true) => 0x63747272,
                    (4, 4, true) => 1,
                    (0xa0, 8, true) => 0,
                    _ => bail!("unsupported AVP CTRR access at {pa:#x}"),
                };
                bytes.copy_from_slice(&value.to_le_bytes()[..len]);
            } else if map.apple && pa == board::PANIC {
                self.record_mmio(pa);
                ensure!(transfer.load, "VMApple guest panic {:#x}", bytes[0]);
                bytes[0] = 3;
            } else if map.apple && platform::handles(pa, len) {
                self.record_mmio(pa);
                self.platform_access(ram, pa, bytes, transfer.load)?;
            } else if map.bdif(pa, len) {
                self.record_mmio(pa);
                let dev = self.boot.target.apple()?;
                dev.boot_access(
                    self.frame.pc,
                    self.frame.x[30],
                    pa,
                    transfer.load,
                    &self.history,
                    self.entries,
                );
                dev.access(ram, &mut self.cache, pa, bytes, transfer.load)?;
                self.frame.exclusive_size = 0;
            } else {
                self.device_access(io, poll, pa, bytes, transfer.load)?;
            }
        }

        if multi && transfer.load {
            self.structure_transfer(w, &mut buf, true)?;
        } else if transfer.load {
            for (src, reg) in buf.chunks(transfer.len).zip(regs.into_iter().flatten()) {
                if vector {
                    let mut value = if lane.is_some() {
                        self.frame.vectors[reg as usize].to_le_bytes()
                    } else {
                        [0; 16]
                    };
                    if replicate(w) {
                        let size = if w & (1 << 30) != 0 { 16 } else { 8 };
                        for dst in value[..size].chunks_exact_mut(transfer.len) {
                            dst.copy_from_slice(src);
                        }
                    } else {
                        value[offset..offset + transfer.len].copy_from_slice(src);
                    }
                    self.frame.vectors[reg as usize] = u128::from_le_bytes(value);
                    continue;
                }
                let mut value = [0; 8];
                if transfer.signed && src[transfer.len - 1] & 128 != 0 {
                    value.fill(255);
                }

                value[..transfer.len].copy_from_slice(src);
                let value = u64::from_le_bytes(value);
                self.write(
                    reg,
                    if transfer.wide {
                        value
                    } else {
                        value as u32 as u64
                    },
                );
            }
        } else if transfer.exclusive {
            self.write(w >> 16 & 31, 0);
        }

        if authenticated_load(w) && w & 0x800 != 0 {
            self.frame.x[(w >> 5 & 31) as usize] = transfer.va;
        } else if transfer.writeback != 0 {
            let base = &mut self.frame.x[(w >> 5 & 31) as usize];
            *base = base.wrapping_add_signed(transfer.writeback as i64);
        }

        Ok(true)
    }

    fn structure_transfer(&mut self, w: u32, buf: &mut [u8], load: bool) -> Result<()> {
        let (total, regs, width) = structure(w)?;
        for index in 0..regs {
            let reg = &mut self.frame.vectors[(w as usize + index) & 31];
            let mut bytes = if load { [0; 16] } else { reg.to_le_bytes() };
            for (lane, element) in bytes[..total / regs].chunks_exact_mut(width).enumerate() {
                let offset = (lane * regs + index) * width;
                let memory = &mut buf[offset..offset + width];
                if load {
                    element.copy_from_slice(memory);
                } else {
                    memory.copy_from_slice(element);
                }
            }
            if load {
                *reg = u128::from_le_bytes(bytes);
            }
        }
        Ok(())
    }

    fn record_mmio(&mut self, pa: u64) {
        self.mmio += 1;
        self.last_mmio = pa;
    }

    fn device_access(
        &mut self,
        io: &impl CpuIo,
        poll: &mut impl FnMut(),
        pa: u64,
        bytes: &mut [u8],
        load: bool,
    ) -> Result<()> {
        self.record_mmio(pa);

        if io.is_mmio(pa) {
            if load {
                io.read_mmio(VpIndex::BSP, pa, bytes)
                    .now_or_never()
                    .context("unexpected deferred serial read")?;
            } else {
                io.write_mmio(VpIndex::BSP, pa, bytes)
                    .now_or_never()
                    .context("unexpected deferred serial write")?;
            }

            poll();
        } else if load {
            ensure!(self.gic.dist.read(pa, bytes), "invalid GIC read {pa:#x}");
        } else {
            ensure!(
                self.gic.dist.write(pa, bytes, |_| {}),
                "invalid GIC write {pa:#x}"
            );
        }

        Ok(())
    }

    fn is_device(&self, io: &impl CpuIo, pa: u64, len: usize) -> bool {
        let map = self.mmu.board;
        board::contains(map.gicd, GICD_SIZE as usize, pa, len)
            || board::contains(map.gicr, GICR_SIZE as usize, pa, len)
            || map.ctrr(pa, len)
            || (map.apple && pa == board::PANIC && len == 1)
            || (map.apple && platform::handles(pa, len))
            || map.bdif(pa, len)
            || (io.is_mmio(pa) && io.is_mmio(pa.saturating_add(len as u64 - 1)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::BASE;

    #[test]
    fn authenticated_load_signed_offsets_and_overlap() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.frame.x[9] = BASE + 4096;
        let load = vp.transfer(0xf8205d2a).unwrap().unwrap(); // ldraa x10,[x9,#40]!
        assert!(load.load && load.wide);
        assert_eq!(load.va, BASE + 4096 + 40);
        assert_eq!(vp.frame.x[9], BASE + 4096);
        assert_eq!(vp.transfer(0xf8e0052a).unwrap().unwrap().va, BASE);
        assert!(vp.transfer(0xf8205d29).is_err());
    }

    #[test]
    fn structure_lanes_and_interleaving() {
        assert_eq!(single_lane(0x0d401820), Some((1, 6)));
        assert_eq!(single_lane(0x4d4085b0), Some((8, 8)));
        assert_eq!(single_lane(0x4d408000), Some((4, 8)));
        assert_eq!(single_lane(0x4d409400), None);
        assert_eq!(single_lane(0x0d40c000), None);

        let mut vp = Vp::for_test(BASE, 0);
        let mut data = std::array::from_fn::<_, 64, _>(|i| i as u8);
        let ld4 = 0x4c40001e; // ld4 {v30.16b, v31.16b, v0.16b, v1.16b}, [x0]
        vp.structure_transfer(ld4, &mut data, true).unwrap();
        assert_eq!(
            vp.frame.vectors[0].to_le_bytes(),
            std::array::from_fn(|i| 4 * i as u8 + 2)
        );
        let mut copy = [0u8; 64];
        vp.structure_transfer(ld4 & !(1 << 22), &mut copy, false)
            .unwrap();
        assert_eq!(data, copy);
        assert!(structure(0x0c400c00).is_err());
    }
}
