use super::{Access, HZ, Vp};
use aarch64defs::{SystemReg as Reg, SystemRegEncoding};
use anyhow::{Result, bail, ensure};
use guestmem::GuestMemory;

impl Vp {
    pub(super) fn sys(&mut self, w: u32, ram: &GuestMemory) -> Result<()> {
        let reg = w & 0xffffffe0;
        match reg {
            0xd5088000..=0xd5088fff if !self.user() => self.cache.flush(), // TLBI, one VP
            0xd5087800 | 0xd5087820 | 0xd5087840 | 0xd5087860 if !self.user() => {
                let access = if w & 32 != 0 {
                    Access::Write
                } else {
                    Access::Read
                };
                let va = self.read(w & 31);
                let par = match self.mmu.walk(ram, va, w & 64 != 0, access) {
                    Ok(pa) => (pa & !4095) | 0xff00_0000_0000_0080,
                    Err(fault) => (fault.status << 1) | 1,
                };
                self.regs.insert(0xc3a0, par);
            }
            // Normal RAM is coherent. Code writes already invalidate cached blocks.
            0xd5087500 | 0xd5087520 | 0xd5087640 | 0xd5087100 | 0xd5087600 | 0xd5087620
            | 0xd5087a40 | 0xd5087e40 | 0xd50b7520 | 0xd50b7a20 | 0xd50b7b20 | 0xd50b7e20 => {}
            _ => bail!("unsupported SYS operation {reg:#x}"),
        }
        Ok(())
    }

    pub(super) fn register(&mut self, w: u32) -> Result<()> {
        let value = self.read(w & 31);
        let write = w & (1 << 21) == 0;
        let raw = (w >> 5) & 0xffff;
        let reg = Reg(SystemRegEncoding::from(w & 0x1fffe0));

        if w & 0xfff8f01f == 0xd500401f {
            ensure!(!self.user(), "privileged PSTATE write");
            let mask = u64::from(w >> 8 & 15) << 6;
            match w >> 5 & 7 {
                6 => self.pstate |= mask,
                7 => self.pstate &= !mask,
                5 => self.state((self.pstate & !1) | ((mask >> 6) & 1) | self.nzcv()),
                _ => bail!("unsupported PSTATE write"),
            }
            return Ok(());
        }

        let user_accessible = matches!(reg, Reg::FPCR | Reg::FPSR)
            || matches!(raw, 0xda10 | 0xde82 | 0xde83 | 0xdf00..=0xdf02 | 0xd801 | 0xd807);
        ensure!(!self.user() || user_accessible, "privileged system register in user mode");

        if write {
            match reg {
                Reg::SCTLR => {
                    self.mmu.sctlr = value;
                    self.cache.flush();
                }
                Reg::TCR_EL1 => {
                    self.mmu.tcr = value;
                    self.cache.flush();
                }
                Reg::TTBR0_EL1 | Reg::TTBR1_EL1 => {
                    self.mmu.ttbr[usize::from(reg == Reg::TTBR1_EL1)] = value;
                    self.cache.flush();
                }
                Reg::VBAR => self.vbar = value & !2047,
                Reg::SP_EL0 => {
                    if self.pstate & 1 != 0 {
                        self.other_sp = value;
                    } else {
                        self.frame.x[31] = value;
                    }
                }
                Reg::ELR_EL1 => self.elr = value,
                Reg::SPSR_EL1 => self.spsr = value,
                Reg::ESR_EL1 => self.esr = value,
                Reg::FAR_EL1 => self.far = value,
                Reg::ICC_PMR_EL1 => self.gic.priority = value & 255,
                Reg::ICC_IGRPEN1_EL1 => self.gic.enable = value & 1 != 0,
                Reg::ICC_DIR_EL1 => {} // Combined priority drop and deactivation on EOI.
                Reg::ICC_EOIR1_EL1 | Reg::ICC_EOIR0_EL1 | Reg::ICC_SGI1R_EL1 => {
                    if reg == Reg::ICC_SGI1R_EL1 || value < 64 {
                        self.gic
                            .dist
                            .write_sysreg(&mut self.gic.cpu, reg, value, |_| {});
                    }
                }
                _ => match raw {
                    0xda10 => self.state(self.pstate | value & 0xf0000000),
                    0xda11 => self.pstate = (self.pstate & !0x3c0) | (value & 0x3c0),
                    0xdf10..=0xdf12 | 0xdf18..=0xdf1a => {
                        let now = self.ticks();
                        let timer = &mut self.timers[(raw >> 3 & 1) as usize];
                        match raw & 7 {
                            0 => timer.compare = now.wrapping_add_signed(value as i32 as i64),
                            1 => timer.ctl = value & 3,
                            _ => timer.compare = value,
                        }

                        // Timers are level-triggered, including while IRQs are masked.
                        self.pending();
                    }
                    _ if stored(raw) => {
                        self.regs.insert(raw, value);
                    }
                    _ => bail!("unsupported MSR {reg:?} ({raw:#x})"),
                },
            }
        } else {
            let read = match reg {
                Reg::SCTLR => self.mmu.sctlr,
                Reg::TCR_EL1 => self.mmu.tcr,
                Reg::TTBR0_EL1 => self.mmu.ttbr[0],
                Reg::TTBR1_EL1 => self.mmu.ttbr[1],
                Reg::VBAR => self.vbar,
                Reg::SP_EL0 => {
                    if self.pstate & 1 != 0 {
                        self.other_sp
                    } else {
                        self.frame.x[31]
                    }
                }
                Reg::ELR_EL1 => self.elr,
                Reg::SPSR_EL1 => self.spsr,
                Reg::ESR_EL1 => self.esr,
                Reg::FAR_EL1 => self.far,
                Reg::MPIDR_EL1 => 0x80000000,
                Reg::ID_AA64PFR0_EL1 => 0x1000011, // EL0/1 A64, FP, AdvSIMD and GIC
                Reg::ID_AA64MMFR0_EL1 => 0x0f100005, // 48-bit PA, 4K + 16K
                Reg::ID_AA64DFR0_EL1 => 0x103006,
                Reg::CTR_EL0 => 0x8444c004,
                Reg::CNTFRQ_EL0 => HZ,
                Reg::CNTPCT_EL0 | Reg::CNTVCT_EL0 => self.ticks(),
                Reg::ICC_PMR_EL1 => self.gic.priority,
                Reg::ICC_IGRPEN1_EL1 => u64::from(self.gic.enable),
                Reg::ICC_IAR1_EL1 => self.gic.dist.ack(&mut self.gic.cpu, true) as u64,
                Reg::ICC_SRE_EL1 => 1,
                Reg::ICC_CTLR_EL1 => 0x400,
                _ => match raw {
                    0xc000 => 0x410fd030, // MIDR
                    0xc212 => if self.user() { 0 } else { 4 },
                    0xc210 => self.pstate & 1,
                    0xda10 => self.nzcv(),
                    0xda11 => self.pstate & 0x3c0,
                    0xc001 => 0x80000000,
                    0xc004 => 0x10,
                    0xc006 | 0xc008..=0xc03f | 0xc801 | 0xc800 | 0xc807 => 0,
                    0xd807 => 0x10, // DC ZVA prohibited
                    0xdf10..=0xdf12 | 0xdf18..=0xdf1a => {
                        let now = self.ticks();
                        let timer = &self.timers[(raw >> 3 & 1) as usize];
                        match raw & 7 {
                            0 => timer.compare.wrapping_sub(now) as u32 as u64,
                            1 => timer.ctl | (u64::from(now >= timer.compare) << 2),
                            _ => timer.compare,
                        }
                    }
                    _ if stored(raw) => self.regs.get(&raw).copied().unwrap_or_default(),
                    _ => bail!("unsupported MRS {reg:?} ({raw:#x})"),
                },
            };
            self.write(w & 31, read);
        }
        Ok(())
    }
}

// Backing storage for unbanked EL1 registers with no additional hardware
// in the single-VP profile (debug, cache selector, memory types and TLS).
fn stored(raw: u32) -> bool {
    matches!(
        raw,
        0x8000..=0x80ff
            | 0xc081..=0xc082
            | 0xc288..=0xc289
            | 0xc3a0
            | 0xc510
            | 0xc518
            | 0xc640..=0xc66f
            | 0xc681..=0xc684
            | 0xc708
            | 0xd000
            | 0xda20..=0xda21
            | 0xde82..=0xde83
    )
}
