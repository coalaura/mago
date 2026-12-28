//! VMApple configurable text read-only regions. Firmware describes ranges
//! using the addresses of the first and last 16 KiB pages, inclusive.
use super::{Board, board::CTRR};
use anyhow::{Result, bail, ensure};

const PAGE_SHIFT: u32 = 14;
const PAGE_MASK: u64 = (1 << PAGE_SHIFT) - 1;
const ENABLE: u64 = 1;
const LOCK: u64 = 4;
const REGION_BASE: u64 = 0x40;
const REGION_STRIDE: u64 = 0x20;
const REGION_COUNT: usize = 8;
const LAST_REGION_BYTE: u64 = REGION_BASE + REGION_COUNT as u64 * REGION_STRIDE - 1;
const CONTROL_WORD: usize = 2;

#[derive(Default)]
pub(super) struct Ctrr {
    regions: [[u64; 3]; REGION_COUNT],
    active: bool,
}

impl Ctrr {
    pub fn protects(&self, pa: u64) -> bool {
        let page = pa & !PAGE_MASK;
        self.active
            && self.regions.iter().any(|&[first, last, control]| {
                control & ENABLE != 0 && (first..=last).contains(&page)
            })
    }

    // Return true when cached writable translations need invalidation.
    pub fn access(&mut self, board: Board, pa: u64, bytes: &mut [u8], load: bool) -> Result<bool> {
        let offset = pa - CTRR;
        let last_page = (board.base + board.size as u64 - 1) & !PAGE_MASK;
        let value = match (offset, bytes.len(), load) {
            (0, 4, true) => 0x63747272,
            (4, 4, true) => 1,
            (0xc, 4, true) => self.regions.len() as u64,
            (0x10, 4, true) => u64::from(PAGE_SHIFT),
            (0x20, 8, true) => board.base,
            (0x28, 8, true) => last_page,
            (REGION_BASE..=LAST_REGION_BYTE, 8, _) if matches!(offset % REGION_STRIDE, 0 | 8 | 16) => {
                let region_offset = offset - REGION_BASE;
                let slot = (region_offset / REGION_STRIDE) as usize;
                let field = ((region_offset % REGION_STRIDE) / 8) as usize;
                let region = &mut self.regions[slot];
                if !load {
                    let value = u64::from_le_bytes((&*bytes).try_into().unwrap());
                    let [first, last, control] = *region;
                    ensure!(control & LOCK == 0, "locked CTRR slot {slot}");
                    if field != CONTROL_WORD {
                        ensure!(
                            value & PAGE_MASK == 0 && (board.base..=last_page).contains(&value),
                            "invalid CTRR address {value:#x}"
                        );
                    } else if value & ENABLE != 0 {
                        ensure!(
                            first >= board.base && first <= last,
                            "invalid CTRR range in slot {slot}"
                        );
                        self.active = true;
                    }
                    region[field] = value;
                    return Ok(field == CONTROL_WORD || control & ENABLE != 0);
                }
                region[field]
            }
            _ => bail!("unsupported AVP CTRR access at {pa:#x}"),
        };
        bytes.copy_from_slice(&value.to_le_bytes()[..bytes.len()]);
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::{Access, Mmu};
    use guestmem::GuestMemory;

    #[test]
    fn protected_pages_are_inclusive_and_locked_until_reset() {
        let board = Board::apple(1 << 20);
        let mut mmu = Mmu {
            board,
            ..Default::default()
        };
        let ram = GuestMemory::allocate(board.allocation());
        let first = board.base + 0x4000;
        let last = board.base + 0x8000;
        for (offset, value) in [(0x40, first), (0x48, last), (0x50, 7)] {
            let flush = mmu
                .ctrr
                .access(board, CTRR + offset, &mut value.to_le_bytes(), false)
                .unwrap();
            assert_eq!(flush, offset == 0x50);
            let mut readback = [0; 8];
            mmu.ctrr
                .access(board, CTRR + offset, &mut readback, true)
                .unwrap();
            assert_eq!(u64::from_le_bytes(readback), value);
        }
        for pa in [first, last + PAGE_MASK] {
            assert!(mmu.walk(&ram, pa, false, Access::Write).is_err());
            assert_eq!(mmu.walk(&ram, pa, true, Access::Read).unwrap(), pa);
            assert_eq!(mmu.walk(&ram, pa, false, Access::Fetch).unwrap(), pa);
        }
        for pa in [first - 1, last + PAGE_MASK + 1] {
            assert_eq!(mmu.walk(&ram, pa, false, Access::Write).unwrap(), pa);
        }
        assert!(
            mmu.ctrr
                .access(board, CTRR + 0x50, &mut [0; 8], false)
                .is_err()
        );
        assert!(
            mmu.ctrr
                .access(board, CTRR + 0x40, &mut last.to_le_bytes(), false)
                .is_err()
        );
        assert!(mmu.ctrr.protects(first));
        assert!(!Ctrr::default().protects(first));
    }

    #[test]
    fn invalid_registers_and_ranges_are_rejected() {
        let board = Board::apple(1 << 20);
        let mut ctrr = Ctrr::default();
        for (offset, value) in [
            (0x40, board.base + 1),
            (0x48, board.base + (1 << 20)),
            (0x50, 7),
            (0x58, 0),
            (0x140, 0),
            (0x20, 0),
        ] {
            assert!(
                ctrr.access(board, CTRR + offset, &mut value.to_le_bytes(), false)
                    .is_err()
            );
        }
        assert!(ctrr.access(board, CTRR + 0x40, &mut [0; 4], true).is_err());
        assert!(!ctrr.protects(board.base));
    }
}
