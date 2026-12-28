//! Branch Target Identification for the VMApple VP. Validate landing pads
//! before taking a cached link. BTYPE survives exceptions via SPSR_EL1.
use super::{Access, BTYPE, Fault, Vp};
use anyhow::Result;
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
    // As with landing(), false means the guest took an exception. The
    // caller must leave LR and the exception PC untouched in that case.
    pub(super) fn branch_type(&mut self, w: u32, ram: &GuestMemory) -> Result<bool> {
        if !self.mmu.board.apple {
            return Ok(true);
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
                Err(fault) => {
                    self.cache.events.branch_faults += 1;
                    self.abort(fault)?;
                    return Ok(false);
                }
            }
        };
        self.pstate = (self.pstate & !BTYPE) | (kind << 10);
        Ok(true)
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
        if !guarded && kind == 1 {
            // An unguarded destination accepts both jump types.
            self.cache.remember_landing(pc, 3);
        }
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
    fn revoked_authenticated_branch_source_faults_before_side_effects() {
        use crate::system::{Board, Stop};

        let pc = 0x101487724u64;
        let word = 0xd71f0890u32; // braa x4, x16
        let board = Board::apple(1 << 20);
        let ram = GuestMemory::allocate(board.allocation());
        let mut vp = Vp::for_test(pc, 0);
        vp.vbar = 0x8000;
        vp.mmu.board = board;
        vp.mmu.sctlr = 1;
        vp.mmu.tcr = 28 | (2 << 14);
        vp.mmu.ttbr[0] = board.base;
        let leaf = 0x4000 + ((pc >> 14) & 2047) * 8;
        ram.write_plain((pc >> 25) * 8, &(board.base + 0x4003))
            .unwrap();
        ram.write_plain(leaf, &(board.base + 0x104c3)).unwrap();
        ram.write_plain(0x10000 + (pc & 0x3fff), &word).unwrap();
        vp.state(0);
        vp.frame.x[30] = 0x1234;
        let run = |vp: &mut Vp| {
            vp.cache
                .run(&mut vp.frame, &vp.mmu, &ram, true, 64)
                .unwrap()
        };
        assert!(matches!(run(&mut vp), Stop::Assist(w) if w == word));

        vp.state(5);
        ram.write_plain(leaf, &0u64).unwrap();
        vp.state(0);
        assert!(matches!(run(&mut vp), Stop::Fault(f) if f.va == pc && f.access == Access::Fetch));

        // Also cover a failed walk inside an already dispatched assist.
        assert!(!vp.branch_type(word, &ram).unwrap());
        assert_eq!((vp.far, vp.elr, vp.esr), (pc, pc, 0x82000007));
        assert_eq!((vp.frame.pc, vp.frame.x[30]), (0x8400, 0x1234));
        assert_eq!(vp.spsr & BTYPE, 0);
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
