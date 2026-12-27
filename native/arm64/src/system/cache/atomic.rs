//! Single-VP fast path. Like system::atomic, only the VP touches RAM while a
//! block runs. DMA and interrupts run on the dispatcher. Do not use this
//! lowering for concurrent VPs or asynchronous writes into guest RAM.
use super::lookup;
use crate::decode::{Instruction, Memory, Op as Scalar, Operand, zero};
use crate::emit::Allocation;
use anyhow::Result;
use iced_x86::code_asm::*;

#[derive(Clone, Copy)]
pub(super) enum Op {
    Load,
    Store,
    CompareSwap,
    Update(u32),
}

pub(super) fn decode(w: u32) -> Option<Op> {
    // No exclusives, pair transfers, unprivileged accesses or CASP.
    match w & 0x3ffffc00 {
        0x08dffc00 | 0x38bfc000 => Some(Op::Load), // LDAR / LDAPR
        0x089ffc00 => Some(Op::Store),             // STLR
        _ if w & 0x3fa07c00 == 0x08a07c00 => Some(Op::CompareSwap),
        _ if w & 0x3f200c00 == 0x38200000 => match (w >> 12) & 15 {
            op @ (0..=3 | 8) => Some(Op::Update(op)),
            _ => None,
        },
        _ => None,
    }
}

impl Op {
    pub(super) fn emit(
        self,
        a: &mut CodeAssembler,
        regs: &Allocation,
        w: u32,
        slow: CodeLabel,
    ) -> Result<()> {
        let rn = (w >> 5 & 31) as usize;
        let rt = zero((w & 31) as usize);
        let rs = zero((w >> 16 & 31) as usize);
        let size = 1u32 << (w >> 30);
        regs.read(a, rax, rn)?;
        if size > 1 {
            a.test(eax, size - 1)?;
            a.jnz(slow)?;
        }
        // Natural alignment implies a single page. Only the read bank
        // accepts readonly RAM. All writes require a live store entry,
        // which excludes executable aliases and outstanding reservations.
        let load = matches!(self, Self::Load);
        lookup(a, 1, load, slow)?;
        if matches!(self, Self::Load | Self::Store) {
            let mem = Memory {
                size,
                load,
                signed: false,
                pair: None,
                offset: Operand::Immediate(0),
                writeback: 0,
            };
            return regs.transfer(
                a,
                Instruction {
                    op: Scalar::Memory(mem),
                    rd: rt,
                    rn,
                    wide: size == 8,
                },
                mem,
            );
        }

        let address = rdx + rax;
        match size {
            1 => a.movzx(r10d, byte_ptr(address))?,
            2 => a.movzx(r10d, word_ptr(address))?,
            4 => a.mov(r10d, dword_ptr(address))?,
            _ => a.mov(r10, qword_ptr(address))?,
        }
        regs.read(a, r11, rs)?;
        let mut done = a.create_label();
        let dst = match self {
            Self::CompareSwap => {
                match size {
                    1 => a.cmp(r10b, r11b)?,
                    2 => a.cmp(r10w, r11w)?,
                    4 => a.cmp(r10d, r11d)?,
                    _ => a.cmp(r10, r11)?,
                }
                a.jne(done)?;
                regs.read(a, r11, rt)?;
                rs
            }
            Self::Update(op) => {
                // Truncation on the store implements the narrow forms.
                match op {
                    0 => a.add(r11, r10)?,
                    1 => {
                        a.not(r11)?;
                        a.and(r11, r10)?;
                    }
                    2 => a.xor(r11, r10)?,
                    3 => a.or(r11, r10)?,
                    8 => {} // SWP
                    _ => unreachable!(),
                }
                rt
            }
            _ => unreachable!(),
        };
        match size {
            1 => a.mov(byte_ptr(address), r11b)?,
            2 => a.mov(word_ptr(address), r11w)?,
            4 => a.mov(dword_ptr(address), r11d)?,
            _ => a.mov(qword_ptr(address), r11)?,
        }
        if matches!(self, Self::CompareSwap) {
            a.set_label(&mut done)?;
            // A discarded comparison result still needs a label target.
            if dst == crate::decode::ZERO {
                a.nop()?;
            }
        }
        regs.write(a, dst, r10)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::{Access, BASE, PAGE, SIZE, Vp, cache::Stop};
    use guestmem::GuestMemory;

    const BRK: u32 = 0xd4200000;

    #[test]
    fn lse_fast_paths_match_vp_including_narrow_and_aliased_registers() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        let mut reference = Vp::for_test(BASE, 0);
        let va = BASE + PAGE;
        let mut pc = 0u64;
        let opcodes = [
            0x08a07c00, 0x08e0fc00, 0x38200000, 0x38e01000, 0x38a02000, 0x38603000, 0x38e08000,
            0x38bfc000,
        ];

        for width in 0..4 {
            for opcode in opcodes {
                for (src, dst) in [(1, 2), (2, 2), (31, 31), (1, 0)] {
                    let word = opcode | (width << 30) | (src << 16) | dst;
                    assert!(decode(word).is_some());
                    ram.write_plain(pc, &word).unwrap();
                    ram.write_plain(pc + 4, &BRK).unwrap();

                    for old in [0u64, 0x8123456789abcdef, 0xfedcba98765432ef] {
                        vp.frame.pc = BASE + pc;
                        vp.frame.x = [0; 32];
                        vp.frame.x[0] = va;
                        vp.frame.x[1] = 0x8123456789abcdef;
                        vp.frame.x[2] = 0xfedcba98765432ef;

                        reference.frame.x = vp.frame.x;
                        ram.write_plain(PAGE, &old).unwrap();
                        assert!(reference.atomic(word, &ram).unwrap());
                        let expected = ram.read_plain::<u64>(PAGE).unwrap();

                        ram.write_plain(PAGE, &old).unwrap();
                        vp.cache.fill(vp.mmu.board, va, va, Access::Write);
                        vp.cache.fill(vp.mmu.board, va, va, Access::Read);
                        let mut stop = vp
                            .cache
                            .run(&mut vp.frame, &vp.mmu, &ram, false, 8)
                            .unwrap();
                        if matches!(stop, Stop::Assist(raw) if raw == word) {
                            vp.cache.fill(vp.mmu.board, va, va, Access::Write);
                            stop = vp
                                .cache
                                .run(&mut vp.frame, &vp.mmu, &ram, false, 8)
                                .unwrap();
                        }

                        assert!(matches!(stop, Stop::Assist(BRK)), "{word:x}");
                        assert_eq!(vp.frame.x, reference.frame.x, "{word:x}");
                        assert_eq!(ram.read_plain::<u64>(PAGE).unwrap(), expected, "{word:x}");
                    }
                    pc += 8;
                }
            }
        }
    }

    #[test]
    fn ordered_access_needs_alignment_and_correct_translation() {
        let ram = GuestMemory::allocate(SIZE);
        let mut vp = Vp::for_test(BASE, 0);
        let addr = BASE + PAGE;
        let words = [0x089ffd09, 0xc89ffd09, 0x88dffd09, 0xc8dffd09, 0xb8290108];

        for (i, word) in words.into_iter().enumerate() {
            let pc = i as u64 * 8;
            ram.write_plain(pc, &word).unwrap();
            ram.write_plain(pc + 4, &BRK).unwrap();

            let run = |vp: &mut Vp, va| {
                vp.frame.pc = BASE + pc;
                vp.frame.x[8] = va;
                vp.frame.x[9] = 0xaabbccdd11223344;
                let Stop::Assist(raw) = vp
                    .cache
                    .run(&mut vp.frame, &vp.mmu, &ram, false, 8)
                    .unwrap()
                else {
                    panic!("expected an assist for {word:x} at {va:x}")
                };
                raw
            };

            let load = matches!(decode(word), Some(Op::Load));
            let (required, wrong) = if load {
                (Access::Read, Access::Write)
            } else {
                (Access::Write, Access::Read)
            };
            vp.cache.clear_data();
            vp.cache.fill(vp.mmu.board, addr, addr, wrong);
            assert_eq!(run(&mut vp, addr), word);

            vp.cache.fill(vp.mmu.board, addr, addr, required);
            if word >> 30 != 0 {
                assert_eq!(run(&mut vp, addr + 1), word);
                assert_eq!((vp.frame.pc, vp.frame.remaining), (BASE + pc, 7));
            }

            ram.write_plain(PAGE, &0xaaaabbbbccccddddu64).unwrap();
            assert_eq!(run(&mut vp, addr), BRK);
            let value = ram.read_plain::<u64>(PAGE).unwrap();
            match word {
                0x089ffd09 => assert_eq!(value, 0xaaaabbbbccccdd44),
                0xc89ffd09 => assert_eq!(value, 0xaabbccdd11223344),
                0x88dffd09 => assert_eq!(vp.frame.x[9], 0xccccdddd),
                0xc8dffd09 => assert_eq!(vp.frame.x[9], 0xaaaabbbbccccdddd),
                _ => assert_eq!(vp.frame.x[8], 0xccccdddd),
            }

            if !load {
                vp.cache.clear_stores();
                assert_eq!(run(&mut vp, addr), word);
            }
        }

        for word in [0xc85f7c00, 0xc8007c00, 0x48207c82, 0x38204000] {
            assert!(decode(word).is_none());
        }
    }
}
