//! Branch Target Identification for the VMApple VP. Validate landing pads
//! before taking a cached link. BTYPE survives exceptions via SPSR_EL1.
use super::{Access, BTYPE, Fault, Vp};
use anyhow::{Result, bail};
use guestmem::GuestMemory;

fn allowed(word: u32, kind: u64, strict: bool) -> bool {
    match word {
        0xd503245f => kind != 3,                                   // BTI c
        0xd503249f => kind != 2,                                   // BTI j
        0xd50324df => true,                                        // BTI jc
        0xd503233f | 0xd503237f => !strict || kind != 3,           // PACIASP / PACIBSP
        _ => matches!(word & 0xffe0001f, 0xd4200000 | 0xd4400000), // BRK / HLT take priority
    }
}

impl Vp {
    pub(super) fn branch_type(&mut self, w: u32, ram: &GuestMemory) -> Result<()> {
        if !self.mmu.board.apple {
            return Ok(());
        }
        let kind = if w & (1 << 21) != 0 {
            2
        } else if matches!(w >> 5 & 31, 16 | 17) {
            1
        } else {
            let mapping = self
                .mmu
                .resolve(ram, self.frame.pc, self.user(), Access::Fetch);
            match mapping {
                Ok((_, true)) => 3,
                Ok((_, false)) => 1,
                Err(_) => bail!("invalid branch source"),
            }
        };
        self.pstate = (self.pstate & !BTYPE) | (kind << 10);
        Ok(())
    }

    pub(super) fn landing(&mut self, ram: &GuestMemory) -> Result<bool> {
        let pc = self.frame.pc;
        let (pa, guarded) = match self.mmu.resolve(ram, pc, self.user(), Access::Fetch) {
            Ok(m) => m,
            Err(fault) => {
                self.abort(fault)?;
                return Ok(false);
            }
        };
        let kind = (self.pstate & BTYPE) >> 10;
        if guarded {
            let Some(offset) = self.mmu.board.offset(pa, 4, Access::Fetch) else {
                self.abort(Fault::external(pc, Access::Fetch))?;
                return Ok(false);
            };
            let strict = self.mmu.sctlr & (1 << if self.user() { 35 } else { 36 }) != 0;
            if !allowed(ram.read_plain(offset)?, kind, strict) {
                self.exception(false, 0x36000000 | kind, pc);
                return Ok(false);
            }
        }
        self.cache.remember_landing(pc, kind);
        self.pstate &= !BTYPE;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::BASE;

    #[test]
    fn guarded_targets_respect_branch_type() {
        for kind in 1..=3 {
            assert_eq!(allowed(0xd503245f, kind, true), kind != 3);
            assert_eq!(allowed(0xd503249f, kind, true), kind != 2);
            assert_eq!(allowed(0xd503237f, kind, true), kind != 3);
            assert!(allowed(0xd503237f, kind, false));
            assert!(allowed(0xd50324df, kind, false));
            assert!(!allowed(0xd503201f, kind, false));
        }
    }

    #[test]
    fn guarded_page_raises_branch_target_exception_before_execution() {
        let ram = GuestMemory::allocate(0x8000);
        let mut vp = Vp::for_test(0x1000, 0);
        vp.vbar = 0x8000;
        vp.mmu.sctlr = 1;
        vp.mmu.tcr = 16;
        vp.mmu.ttbr[0] = BASE;
        for i in 0..3 {
            ram.write_plain(i * 4096, &(BASE + (i + 1) * 4096 + 3))
                .unwrap();
        }
        ram.write_plain(0x3008, &((BASE + 0x4403) | (1 << 50)))
            .unwrap();
        ram.write_plain(0x4000, &0xd503249fu32).unwrap(); // bti j
        vp.pstate |= 2 << 10; // BLR
        assert!(!vp.landing(&ram).unwrap());
        assert_eq!((vp.frame.pc, vp.esr, vp.elr), (0x8200, 0x36000002, 0x1000));
        assert_eq!(vp.spsr & BTYPE, 2 << 10);
        vp.frame.pc = vp.elr;
        vp.state(vp.spsr);
        ram.write_plain(0x4000, &0xd503245fu32).unwrap(); // bti c
        assert!(vp.landing(&ram).unwrap());
        assert_eq!(vp.pstate & BTYPE, 0);
    }
}
