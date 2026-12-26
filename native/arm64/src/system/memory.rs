use super::{Access, Fault, GICD_SIZE, GICR_SIZE, PAGE, Vp, board};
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

fn simd_memory(word: u32) -> Result<Memory> {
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
    fn transfer(&self, w: u32) -> Result<Option<Transfer>> {
        let rn = (w >> 5 & 31) as usize;
        let base = self.frame.x[rn];

        if w & 0xbf200000 == 0x0c000000 {
            let len = if w >> 30 & 1 == 1 { 16 } else { 8 };
            let pair = match w >> 12 & 15 {
                7 => None,
                10 => Some(((w + 1) & 31) as usize),
                _ => bail!("unsupported structure transfer"),
            };
            let writeback = if w & (1 << 23) != 0 {
                ensure!(w >> 16 & 31 == 31, "unsupported register increment");
                len * (1 + i32::from(pair.is_some()))
            } else {
                0
            };
            return Ok(Some(Transfer {
                va: base,
                len: len as usize,
                load: w & (1 << 22) != 0,
                signed: false,
                wide: false,
                pair,
                writeback,
                exclusive: false,
            }));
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
        // LDTR/STTR use the unscaled offset format but EL0 permissions.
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
            let pa = match self.mmu.walk(ram, va, self.user() || unprivileged, access) {
                Ok(pa) => pa,
                Err(fault) => {
                    self.abort(fault)?;
                    return Ok(false);
                }
            };

            if map.offset(pa, *len, access).is_some() {
                if !unprivileged && !transfer.exclusive && self.exclusive.is_none() {
                    self.cache.fill(map, va, pa, access);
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
            let reservation = Some((spans[0].0, count));
            if transfer.load {
                self.exclusive = reservation;
                self.cache.clear_stores();
            } else if self.exclusive.take() != reservation {
                self.write(w >> 16 & 31, 1);
                return Ok(true);
            }
        }

        let vector = w & (1 << 26) != 0;
        let mut buf = [0u8; 32];
        let regs = [Some(w & 31), transfer.pair.map(|reg| (reg as u32).min(31))];
        if !transfer.load {
            self.exclusive = None;

            for (dst, reg) in buf.chunks_mut(transfer.len).zip(regs.into_iter().flatten()) {
                let value = if vector {
                    self.vectors[reg as usize]
                } else {
                    u128::from(self.read(reg))
                };
                dst.copy_from_slice(&value.to_le_bytes()[..transfer.len]);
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
            } else if map.apple && pa == board::PANIC {
                self.mmio += 1;
                ensure!(transfer.load, "VMApple guest panic {:#x}", bytes[0]);
                bytes[0] = 3;
            } else if map.bdif(pa, len) {
                self.mmio += 1;
                self.boot
                    .target
                    .apple()?
                    .access(ram, &mut self.cache, pa, bytes, transfer.load)?;
                self.exclusive = None;
            } else {
                self.device_access(io, poll, pa, bytes, transfer.load)?;
            }
        }

        if transfer.load {
            for (src, reg) in buf.chunks(transfer.len).zip(regs.into_iter().flatten()) {
                if vector {
                    let mut value = [0; 16];
                    value[..transfer.len].copy_from_slice(src);
                    self.vectors[reg as usize] = u128::from_le_bytes(value);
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

        if transfer.writeback != 0 {
            let base = &mut self.frame.x[(w >> 5 & 31) as usize];
            *base = base.wrapping_add_signed(transfer.writeback as i64);
        }

        Ok(true)
    }

    fn device_access(
        &mut self,
        io: &impl CpuIo,
        poll: &mut impl FnMut(),
        pa: u64,
        bytes: &mut [u8],
        load: bool,
    ) -> Result<()> {
        self.mmio += 1;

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
            || (map.apple && pa == board::PANIC && len == 1)
            || map.bdif(pa, len)
            || (io.is_mmio(pa) && io.is_mmio(pa.saturating_add(len as u64 - 1)))
    }
}
