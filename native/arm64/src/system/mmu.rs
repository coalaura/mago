//! EL1 stage 1 translation for the advertised 48-bit, non-LPA2 machine.
//! Compute the start level from the number of index bits per descriptor
//! table. For example, 4 KiB pages with a 48-bit VA need four levels.
use super::Board;
use guestmem::GuestMemory;
use std::cell::Cell;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Access {
    Fetch,
    Read,
    Write,
}

#[derive(Debug)]
pub struct Fault {
    pub va: u64,
    pub access: Access,
    pub status: u64,
}

impl Fault {
    pub fn external(va: u64, access: Access) -> Self {
        Self {
            va,
            access,
            status: 0x10,
        }
    }
}

#[derive(Default)]
pub struct Mmu {
    pub board: Board,
    pub pan: bool,
    pub sctlr: u64,
    pub tcr: u64,
    pub ttbr: [u64; 2],
    pub(super) wide_regions: Cell<u64>,
}

impl Mmu {
    // One bit per hashed 16 GiB region (the largest possible group of
    // contiguous L1 blocks). Never narrow an invalidation based on a new
    // descriptor: a cached translation may predate a block split.
    fn region_bit(va: u64) -> u64 {
        1 << ((va >> 34) & 63)
    }

    pub fn narrow_tlbi(&self, va: u64) -> bool {
        self.sctlr & 1 != 0 && self.wide_regions.get() & Self::region_bit(va) == 0
    }

    pub fn walk(
        &self,
        ram: &GuestMemory,
        va: u64,
        user: bool,
        access: Access,
    ) -> Result<u64, Fault> {
        self.resolve(ram, va, user, access).map(|(pa, _)| pa)
    }

    // GP is a leaf attribute of the virtual mapping, never of the cached
    // physical code. Two different aliases may have different BTI policy.
    pub fn resolve(
        &self,
        ram: &GuestMemory,
        va: u64,
        user: bool,
        access: Access,
    ) -> Result<(u64, bool), Fault> {
        if self.sctlr & 1 == 0 {
            return Ok((va, false));
        }

        let fault = |status| Fault { va, access, status };
        let upper = (va >> 55 & 1) as usize;
        let tcr = self.tcr;
        let size = 64 - (tcr >> (upper * 16) & 63);
        let shift = match (upper, tcr >> (14 + upper * 16) & 3) {
            (0, 0) | (1, 2) => 12,
            (0, 2) | (1, 1) => 14,
            _ => return Err(fault(4)),
        };

        let instruction_tagged = tcr >> (51 + upper) & 1 == 0;
        let tbi = tcr >> (37 + upper) & 1 != 0 && (access != Access::Fetch || instruction_tagged);
        let check = if upper == 0 { va } else { !va };
        let check = if tbi {
            check & 0x00ff_ffff_ffff_ffff
        } else {
            check
        };
        if !(25..=48).contains(&size) || check >> size != 0 {
            return Err(fault(0));
        }
        if tcr >> (7 + upper * 16) & 1 != 0 {
            return Err(fault(4));
        }

        let stride = shift - 3;
        let first = 4 - (size - shift).div_ceil(stride);
        let mut table = self.ttbr[upper] & 0x0000_ffff_ffff_fffe;
        let mut no_user = false;
        let mut readonly = false;
        let mut execute_never = false;

        for level in first..=3 {
            let span = shift + (3 - level) * stride;
            let bits = stride.min(size - span);
            let mask = (1u64 << bits) - 1;
            let ptr = (table & !((mask << 3) | 7)) | (((va >> span) & mask) << 3);
            let index = self.board.ram(ptr, 8).ok_or_else(|| fault(0x14 + level))?;

            let pte = ram
                .read_plain::<u64>(index)
                .map_err(|_| fault(0x14 + level))?;
            let next = pte & 2 != 0;
            let block_allowed = level == 2 || (level == 1 && shift == 12);
            if pte & 1 == 0 || (!next && !block_allowed) {
                return Err(fault(4 + level));
            }

            table = pte & 0x0000_ffff_ffff_ffff & !((1 << shift) - 1);
            if level < 3 && next {
                no_user |= pte >> 61 & 1 != 0;
                readonly |= pte >> 62 & 1 != 0;
                execute_never |= pte >> (if user { 60 } else { 59 }) & 1 != 0;
                continue;
            }

            if pte & (1 << 10) == 0 {
                return Err(fault(8 + level));
            }

            no_user |= pte & (1 << 6) == 0;
            readonly |= pte & (1 << 7) != 0;
            execute_never |= pte >> (if user { 54 } else { 53 }) & 1 != 0;
            execute_never |= !readonly && (self.sctlr & (1 << 19) != 0 || (!user && !no_user));

            let pan_denied = !user && self.pan && !no_user;
            let denied = match access {
                Access::Read => pan_denied,
                Access::Write => readonly || pan_denied,
                Access::Fetch => execute_never,
            };
            if (user && no_user) || denied {
                return Err(fault(12 + level));
            }

            if level < 3 || pte & (1 << 52) != 0 {
                let regions = self.wide_regions.get() | Self::region_bit(va);
                self.wide_regions.set(regions);
            }

            let offset = (1u64 << span) - 1;
            return Ok(((table & !offset) | (va & offset), pte & (1 << 50) != 0));
        }
        unreachable!()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::BASE;

    #[test]
    fn four_level_walk_and_permissions() {
        let ram = GuestMemory::allocate(0x8000);
        let mut mmu = Mmu {
            sctlr: 1,
            tcr: 16 | (16 << 16) | (2 << 30),
            ttbr: [BASE | (123 << 48), BASE],
            ..Default::default()
        };
        for n in 0..3 {
            ram.write_plain(n * 4096, &(BASE + (n + 1) * 4096 + 3))
                .unwrap();
        }
        let leaf = BASE + 0x4403;
        ram.write_plain(0x3008, &leaf).unwrap();
        assert_eq!(
            mmu.walk(&ram, 0x1abc, false, Access::Fetch).unwrap(),
            BASE + 0x4abc
        );
        assert_eq!(
            mmu.walk(&ram, 0xffff_0000_0000_1abc, false, Access::Read)
                .unwrap(),
            BASE + 0x4abc
        );
        assert_eq!(
            mmu.walk(&ram, 0x1abc, true, Access::Read)
                .unwrap_err()
                .status,
            15
        );
        ram.write_plain(0x3008, &(leaf | 0xc0 | (1 << 54))).unwrap();
        assert_eq!(
            mmu.walk(&ram, 0x1000, true, Access::Read).unwrap(),
            BASE + 0x4000
        );
        assert!(mmu.walk(&ram, 0x1000, true, Access::Fetch).is_err());
        assert!(mmu.walk(&ram, 0x1000, false, Access::Write).is_err());
        assert!(mmu.walk(&ram, 0x2000, false, Access::Read).is_err());
        mmu.pan = true;
        ram.write_plain(0x3008, &(leaf | 0x40)).unwrap();
        assert_eq!(
            mmu.walk(&ram, 0x1000, false, Access::Read)
                .unwrap_err()
                .status,
            15
        );
        assert!(mmu.walk(&ram, 0x1000, false, Access::Write).is_err());
        assert!(mmu.walk(&ram, 0x1000, true, Access::Write).is_ok());
        ram.write_plain(0x3008, &(leaf | (1 << 50))).unwrap();
        assert_eq!(
            mmu.resolve(&ram, 0x1000, false, Access::Fetch).unwrap(),
            (BASE + 0x4000, true)
        );
    }
}
