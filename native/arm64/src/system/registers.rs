use super::{Access, DIT, HZ, PAN, SSBS, UAO, Vp};
use aarch64defs::{SystemReg as Reg, SystemRegEncoding};
use anyhow::{Result, bail, ensure};
use guestmem::GuestMemory;

impl Vp {
    fn flush_translations(&mut self) {
        let start = self.boot.verbose.then(std::time::Instant::now);
        self.cache.flush();
        self.mmu.clear_wide();
        if let Some(start) = start {
            self.cache.events.flush_time += start.elapsed();
        }
    }

    pub(super) fn sys(&mut self, w: u32, ram: &GuestMemory) -> Result<()> {
        let reg = w & 0xffffffe0;
        match reg {
            0xd50b7420 => {
                if self.user() && self.mmu.sctlr & (1 << 14) == 0 {
                    self.exception(false, 0x02000000, self.frame.pc);
                    return Ok(());
                }
                let va = self.read(w & 31);
                let pa = match self.mmu.walk(ram, va, self.user(), Access::Write) {
                    Ok(pa) => pa & !63,
                    Err(fault) => return self.abort(fault),
                };
                let Some(offset) = self.mmu.board.ram(pa, 64) else {
                    return self.abort(super::Fault::external(va, Access::Write));
                };
                self.frame.exclusive_size = 0;
                self.invalidations += u64::from(self.cache.written(pa));
                ram.write_at(offset, &[0; 64])?;
                self.cache.fill(self.mmu.board, va & !63, pa, Access::Write);
            }
            0xd5088000..=0xd5088fff if !self.user() => {
                // VAE1, VAAE1, VALE1 and VAALE1 (local or IS). Other
                // encodings, including ASID and range TLBI, stay global.
                let va = self.read(w & 31) << 12;
                let by_va = reg & !0x4c0 == 0xd5088320;
                if by_va && self.mmu.narrow_tlbi(va) {
                    self.cache.events.tlbi_va += 1;
                    self.cache.invalidate_va(va);
                } else {
                    self.cache.events.tlbi_wide += u64::from(by_va && self.mmu.sctlr & 1 != 0);
                    self.cache.events.tlbi_full += 1;
                    self.flush_translations();
                }
            }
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
        self.next();
        Ok(())
    }

    fn pstate_immediate(&mut self, w: u32) -> Result<()> {
        // FlagM and FlagM2 share this encoding space with MSR (immediate).
        let [_, z, c, v] = self.frame.nzcv;
        match w {
            0xd500401f => self.frame.nzcv[2] ^= 1, // CFINV
            0xd500403f => self.frame.nzcv = [1 ^ (c | z), z & c, c | z, (1 ^ c) & z], // XAFLAG
            0xd500405f => self.frame.nzcv = [0, z | v, c & (1 ^ v), 0], // AXFLAG
            _ => return self.write_pstate_field(w),
        }

        Ok(())
    }

    fn write_pstate_field(&mut self, w: u32) -> Result<()> {
        let immediate = u64::from(w >> 8 & 15);
        // Match both op1 and op2 so unsupported fields cannot alias valid writes.
        let field = match w & !0xf00 {
            // Guest-visible state only. The JIT provides no host timing or
            // speculation guarantees.
            0xd503405f => {
                if self.user()
                    && let Some(trace) = &mut self.userspace_trace
                {
                    trace.record_dit_write(self.frame.pc, immediate & 1);
                }

                DIT
            }
            0xd503403f => SSBS,
            0xd500407f => UAO,
            0xd500409f => PAN,
            0xd50040bf => 1, // SPSel
            0xd50340df | 0xd50340ff => {
                ensure!(
                    !self.user() || self.mmu.sctlr & (1 << 9) != 0,
                    "privileged DAIF write"
                );

                let mask = immediate << 6;
                if w & 0x20 == 0 {
                    self.pstate |= mask;
                } else {
                    self.pstate &= !mask;
                }

                return Ok(());
            }
            _ => bail!("unsupported PSTATE write {w:#010x}"),
        };
        ensure!(
            !self.user() || matches!(field, DIT | SSBS),
            "privileged PSTATE write"
        );

        let value = if immediate & 1 != 0 { field } else { 0 };
        self.state((self.pstate & !field) | value | self.nzcv());

        Ok(())
    }

    pub(super) fn register(&mut self, w: u32) -> Result<()> {
        if w & 0xfff8f01f == 0xd500401f {
            return self.pstate_immediate(w);
        }

        let value = self.read(w & 31);
        let write = w & (1 << 21) == 0;
        let raw = (w >> 5) & 0xffff;
        let reg = Reg(SystemRegEncoding::from(w & 0x1fffe0));

        let user_timer = match raw {
            0xdf10..=0xdf12 => 1 << 9,
            0xdf18..=0xdf1a => 1 << 8,
            _ => 0,
        };
        let user_accessible = matches!(reg, Reg::FPCR | Reg::FPSR)
            || raw == 0xde83 && !write
            || raw == 0xda11 && self.mmu.sctlr & 512 != 0
            || self.regs.get(&0xc708).copied().unwrap_or_default() & user_timer != 0
            || matches!(
                raw,
                0xda10 | 0xda15 | 0xda16 | 0xde82 | 0xdf00..=0xdf02 | 0xd801 | 0xd807
            );
        ensure!(
            !self.user() || user_accessible,
            "privileged system register in user mode"
        );

        if write {
            if matches!(reg, Reg::SCTLR | Reg::TCR_EL1) {
                self.cache.events.controls += 1;
                self.cache.invalidate_pointers();
            } else if matches!(raw, 0xc108..=0xc10b | 0xc110..=0xc113) {
                // IA/DA and IB/DB are independent banks.
                self.cache.invalidate_bank(raw & 2 != 0);
            }

            match reg {
                Reg::SCTLR => {
                    self.mmu.sctlr = value;
                    self.flush_translations();
                }
                Reg::TCR_EL1 => {
                    self.mmu.tcr = value;
                    self.cache.set_extensions(value);
                    self.flush_translations();
                }
                Reg::TTBR0_EL1 | Reg::TTBR1_EL1 => {
                    let ttbr = &mut self.mmu.ttbr[usize::from(reg == Reg::TTBR1_EL1)];
                    if *ttbr != value {
                        self.cache.events.asid_only += u64::from((*ttbr ^ value) << 16 == 0);
                        *ttbr = value;
                        self.cache.events.ttbr += 1;
                        // Wide mappings in inactive data banks must still
                        // force global invalidation on a matching VA TLBI.
                        let start = self.boot.verbose.then(std::time::Instant::now);
                        self.cache.switch_ttbr(self.mmu.ttbr);
                        if let Some(start) = start {
                            self.cache.events.flush_time += start.elapsed();
                        }
                    } else {
                        self.cache.events.unchanged_ttbr += 1;
                    }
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
                Reg::ICC_IGRPEN0_EL1 => self.gic.group0 = value & 1 != 0,
                Reg::ICC_SRE_EL1 => ensure!(value & 1 != 0, "ICC system registers required"),
                Reg::ICC_CTLR_EL1 => ensure!(value & 2 == 0, "split EOI mode unsupported"),
                Reg::ICC_DIR_EL1 => {} // Combined priority drop and deactivation on EOI.
                Reg::ICC_EOIR1_EL1 | Reg::ICC_EOIR0_EL1 | Reg::ICC_SGI1R_EL1 => {
                    if reg == Reg::ICC_SGI1R_EL1
                        || value < if self.mmu.board.apple { 288 } else { 64 }
                    {
                        if reg != Reg::ICC_SGI1R_EL1
                            && let Some(trace) = &mut self.userspace_trace
                        {
                            trace.schedule.eoi(value as u32);
                        }
                        self.gic
                            .dist
                            .write_sysreg(&mut self.gic.cpu, reg, value, |_| {});
                    }
                }
                _ => match raw {
                    0xc210 => self.state((self.pstate & !1) | (value & 1) | self.nzcv()),
                    0xc213 => self.state((self.pstate & !PAN) | (value & PAN) | self.nzcv()),
                    0xc214 => self.state((self.pstate & !UAO) | (value & UAO) | self.nzcv()),
                    0xda15 => self.state((self.pstate & !DIT) | (value & DIT) | self.nzcv()),
                    0xda16 => self.state((self.pstate & !SSBS) | (value & SSBS) | self.nzcv()),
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
                        self.update_timers();
                    }
                    0xc684 => {
                        if self.frame.tpidr_el1 != value
                            && let Some(trace) = &mut self.userspace_trace
                        {
                            trace.kernel_switch(value);
                        }
                        self.frame.tpidr_el1 = value;
                    }
                    0xde82 => self.frame.tpidr_el0 = value,
                    0xde83 => self.frame.tpidrro_el0 = value,
                    _ if stored(raw) => {
                        self.regs.insert(raw, value);
                        if raw == super::simd::CPACR_EL1 {
                            self.frame.fp_enabled = self.fp_enabled();
                        }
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
                Reg::ID_AA64PFR1_EL1 if self.mmu.board.apple => 1, // BTI
                Reg::ID_AA64MMFR1_EL1 if self.mmu.board.apple => 1 << 20, // PAN
                Reg::ID_AA64ISAR0_EL1 if self.mmu.board.apple => {
                    // SHA3, LSE, SHA256 + SHA512, SHA1
                    (1 << 32) | (2 << 20) | (2 << 12) | (1 << 8)
                }
                Reg::ID_AA64ISAR1_EL1 if self.mmu.board.apple => (1 << 24) | (1 << 4), // GPA, APA
                Reg::CTR_EL0 => 0x8444c004,
                Reg::CNTFRQ_EL0 => HZ,
                Reg::CNTPCT_EL0 | Reg::CNTVCT_EL0 => self.ticks(),
                Reg::ICC_PMR_EL1 => self.gic.priority,
                Reg::ICC_IGRPEN1_EL1 => u64::from(self.gic.enable),
                Reg::ICC_IGRPEN0_EL1 => u64::from(self.gic.group0),
                Reg::ICC_IAR0_EL1 | Reg::ICC_IAR1_EL1 => {
                    let id = self
                        .gic
                        .dist
                        .ack(&mut self.gic.cpu, reg == Reg::ICC_IAR1_EL1);
                    if let Some(trace) = &mut self.userspace_trace {
                        trace.schedule.ack(id as u32);
                    }
                    id as u64
                }
                Reg::ICC_SRE_EL1 => 1,
                Reg::ICC_CTLR_EL1 => 0x400,
                _ => match raw {
                    0xc000 => 0x410fd030, // MIDR
                    0xc212 => {
                        if self.user() {
                            0
                        } else {
                            4
                        }
                    }
                    0xc210 => self.pstate & 1,
                    0xc213 => self.pstate & PAN,
                    0xc214 => self.pstate & UAO,
                    0xda15 => self.pstate & DIT,
                    0xda16 => self.pstate & SSBS,
                    0xda10 => self.nzcv(),
                    0xda11 => self.pstate & 0x3c0,
                    0xc001 => 0x80000000,
                    0xc004 => 0x10,
                    0xc006 | 0xc008..=0xc03f | 0xc801 | 0xc800 | 0xc807 => 0,
                    0xd807 => {
                        if self.user() && self.mmu.sctlr & (1 << 14) == 0 {
                            0x14
                        } else {
                            4
                        }
                    } // 64-byte DC ZVA
                    0xdf10..=0xdf12 | 0xdf18..=0xdf1a => {
                        let now = self.ticks();
                        let timer = &self.timers[(raw >> 3 & 1) as usize];
                        match raw & 7 {
                            0 => timer.compare.wrapping_sub(now) as u32 as u64,
                            1 => timer.ctl | (u64::from(now >= timer.compare) << 2),
                            _ => timer.compare,
                        }
                    }
                    0xc608 => self.interrupt_status(), // ISR_EL1
                    0xc684 => self.frame.tpidr_el1,
                    0xde82 => self.frame.tpidr_el0,
                    0xde83 => self.frame.tpidrro_el0,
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
            | 0xc108..=0xc10b | 0xc110..=0xc113 | 0xc118..=0xc119
            | 0xc288..=0xc289
            | 0xc3a0
            | 0xc510
            | 0xc518
            | 0xc640..=0xc66f
            | 0xc681..=0xc683
            | 0xc708
            | 0xd000
            | 0xda20..=0xda21
    )
}

#[cfg(test)]
mod tests {
    use crate::system::{BASE, DIT, FIQ, GICD, GICR, IRQ, PAN, SCTLR_DSSBS, SSBS, UAO, Vp};

    const ISR: u32 = 0xd538c109; // MRS X9, ISR_EL1

    #[test]
    fn apple_reports_sha_extensions_and_atomics() {
        let mut vp = Vp::for_test(BASE, 0);
        vp.mmu.board.apple = true;
        vp.register(0xd5380600).unwrap(); // MRS X0, ID_AA64ISAR0_EL1
        let isar = vp.frame.x[0];
        assert_eq!((isar >> 8) & 15, 1); // SHA1
        assert_eq!((isar >> 12) & 15, 2); // SHA256 + SHA512
        assert_eq!((isar >> 20) & 15, 2); // LSE
        assert_eq!((isar >> 32) & 15, 1); // SHA3
    }

    #[test]
    fn user_dit_and_ssbs_round_trip_through_exception() {
        let mut vp = Vp::for_test(BASE, 0);
        vp.state(0xa0000000);
        vp.register(0xd503415f).unwrap(); // MSR DIT, #1
        vp.register(0xd503413f).unwrap(); // MSR SSBS, #1
        vp.register(0xd53b42a0).unwrap();
        vp.register(0xd53b42c1).unwrap();
        assert_eq!(&vp.frame.x[..2], &[DIT, SSBS]);

        vp.exception(false, 0x56000080, BASE + 4);
        assert_eq!(vp.spsr, 0xa0000000 | DIT | SSBS);
        assert_eq!(vp.pstate & (DIT | SSBS), DIT);
        vp.state(vp.spsr);
        assert_eq!(vp.pstate, DIT | SSBS);

        vp.register(0xd503405f).unwrap();
        vp.register(0xd503403f).unwrap();
        assert_eq!(vp.pstate, 0);
        vp.register(0xd51b42a0).unwrap();
        vp.register(0xd51b42c1).unwrap();
        assert_eq!(vp.pstate, DIT | SSBS);
        vp.register(0xd51b42df).unwrap(); // MSR SSBS, XZR
        assert_eq!(vp.nzcv(), 0xa0000000);

        vp.mmu.sctlr |= SCTLR_DSSBS;
        vp.exception(true, 0, BASE);
        assert_eq!(vp.pstate & SSBS, SSBS);
        assert_eq!(vp.spsr & SSBS, 0);
    }

    #[test]
    fn pstate_privileges_and_reserved_encodings() {
        let mut vp = Vp::for_test(BASE, 0);
        vp.frame.x[31] = 123;
        vp.register(0xd50040bf).unwrap();
        assert_eq!(vp.frame.x[31], 0);
        vp.register(0xd50041bf).unwrap();
        assert_eq!(vp.frame.x[31], 123);

        vp.register(0xd500417f).unwrap();
        vp.register(0xd500419f).unwrap();
        assert_eq!(vp.pstate & (PAN | UAO), PAN | UAO);
        assert!(vp.mmu.pan);

        vp.state(0);
        for word in [0xd50041bf, 0xd500417f, 0xd500419f, 0xd5034fdf, 0xd5034fff] {
            assert!(vp.register(word).is_err());
            assert_eq!(vp.pstate, 0);
        }

        vp.mmu.sctlr |= 1 << 9; // UMA
        vp.register(0xd5034fdf).unwrap();
        assert_eq!(vp.pstate, 0x3c0);
        vp.register(0xd50343ff).unwrap();
        assert_eq!(vp.pstate, 0x300);

        for word in [0xd5014fff, 0xd5004fdf, 0xd50341bf, 0xd503419f] {
            assert!(vp.register(word).is_err());
            assert_eq!(vp.pstate, 0x300);
        }
    }

    #[test]
    fn flag_conversions_preserve_comparison_results() {
        let mut vp = Vp::for_test(BASE, 0);

        // Less, equal, greater, unordered.
        for (arm, external) in [(8, 0), (6, 6), (2, 2), (3, 4)] {
            vp.state(DIT | (arm << 28));
            vp.register(0xd500405f).unwrap();
            assert_eq!(vp.nzcv(), external << 28);
            vp.register(0xd500403f).unwrap();
            assert_eq!(vp.nzcv(), arm << 28);
            vp.register(0xd500401f).unwrap();
            assert_eq!(vp.nzcv(), (arm ^ 2) << 28);
            assert_eq!(vp.pstate, DIT);
            assert!(vp.register(0xd500411f).is_err());
        }
    }

    fn timer_vp() -> Vp {
        let mut vp = Vp::for_test(BASE, 0);
        // Group 1 physical timer, group 0 virtual timer.
        for (addr, value) in [
            (GICD, 3u32),
            (GICR + 0x10080, 1 << 30),
            (GICR + 0x10100, (1 << 30) | (1 << 27)),
        ] {
            assert!(vp.gic.dist.write(addr, &value.to_le_bytes(), |_| {}));
        }
        vp.gic.priority = 255;
        vp.gic.enable = true;
        vp.gic.group0 = true;
        vp
    }

    fn read_isr(vp: &mut Vp) -> u64 {
        vp.register(ISR).unwrap();
        vp.frame.x[9]
    }

    #[test]
    fn status_tracks_timer_levels_without_acknowledging() {
        let mut vp = timer_vp();
        assert_eq!(read_isr(&mut vp), 0);

        vp.timers[0].compare = u64::MAX;
        vp.timers[0].ctl = 1;
        assert_eq!(read_isr(&mut vp), 0);
        vp.timers[0].compare = 0;
        assert_eq!(read_isr(&mut vp), IRQ);

        vp.timers[1].ctl = 1;
        assert_eq!(read_isr(&mut vp), IRQ | FIQ);
        assert!(!vp.take_interrupt()); // Both masked in PSTATE at reset.
        assert_eq!(read_isr(&mut vp), IRQ | FIQ);

        vp.gic.priority = 0;
        assert_eq!(read_isr(&mut vp), 0);
        vp.gic.priority = 255;

        vp.frame.x[0] = 3; // CNTV_CTL_EL0.IMASK
        vp.register(0xd51be320).unwrap();
        assert_eq!(read_isr(&mut vp), IRQ);

        vp.register(0xd538cc01).unwrap(); // ICC_IAR1_EL1
        assert_eq!(vp.frame.x[1], 30);
        assert_eq!(read_isr(&mut vp), 0);
    }

    #[test]
    fn status_is_privileged_and_fiq_has_its_own_mask() {
        let mut vp = timer_vp();
        vp.timers[1].ctl = 1;
        vp.pstate &= !IRQ;
        assert!(!vp.take_interrupt());

        vp.gic.group0 = false;
        assert_eq!(vp.interrupt_status(), 0);
        vp.gic.group0 = true;

        vp.pstate &= !FIQ;
        assert!(vp.take_interrupt());
        assert_eq!(vp.frame.pc, vp.vbar + 0x300);

        vp.state(0);
        assert!(vp.register(ISR).is_err());
    }
}
