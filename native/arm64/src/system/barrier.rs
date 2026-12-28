use crate::jit::Frame;
use std::arch::x86_64::_mm_lfence;
use std::sync::atomic::{Ordering, fence};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Barrier {
    Memory,
    Speculation,
    Sb,
}

impl Barrier {
    pub(super) fn decode(word: u32) -> Option<Self> {
        match word {
            0xd50330ff => Some(Self::Sb),
            0xd503229f | 0xd503309f | 0xd503349f => Some(Self::Speculation), // CSDB, SSBB, PSSBB
            // All DSB/DMB scopes. Reserved ISB options execute as ISB SY.
            _ if matches!(word & !0xf00, 0xd503309f | 0xd50330bf | 0xd50330df) => Some(Self::Memory),
            // DSB nXS. This single-VP model completes all accesses synchronously.
            _ if word & !0xc00 == 0xd503323f => Some(Self::Memory),
            _ => None,
        }
    }

    pub(super) fn execute(self, frame: &mut Frame, user: bool) {
        if self == Self::Sb && user {
            frame.user_sb_count = frame.user_sb_count.wrapping_add(1);
        }

        fence(Ordering::SeqCst);
        if self != Self::Memory {
            // SAFETY: SSE2 is baseline on the x86-64 JIT host.
            unsafe { _mm_lfence() };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Barrier;
    use crate::system::WFI;

    #[test]
    fn decodes_barrier_options_and_excludes_neighboring_encodings() {
        for option in 0..16 {
            for base in [0xd503309f, 0xd50330bf, 0xd50330df] {
                assert!(Barrier::decode(base | option << 8).is_some());
            }

            let dsb_nxs = Barrier::decode(0xd503303f | option << 8);
            let sb = Barrier::decode(0xd50330ff | option << 8);
            assert_eq!(dsb_nxs.is_some(), option & 3 == 2);
            assert_eq!(sb.is_some(), option == 0);
            assert_eq!(Barrier::decode(0xd503305f | option << 8), None);
        }

        for word in [WFI, 0xd503415f, 0xd503237f, 0xd50330fe, 0xd503301f] {
            assert_eq!(Barrier::decode(word), None);
        }

        for word in [0xd503229f, 0xd503309f, 0xd503349f] {
            assert_eq!(Barrier::decode(word), Some(Barrier::Speculation));
        }
    }
}
