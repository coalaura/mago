//! Exercise the generated code with individual architectural states, including
//! instructions that the current version of Clang may not select.

use crate::decode::SP;
use crate::jit::{Exit, Frame, Program, QUANTUM};
use crate::{DATA, RAM_SIZE};
use guestmem::GuestMemory;

const HVC: u32 = 0xd4000002;

fn program(words: &[u32]) -> Program {
    let image: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    Program::translate(&image).unwrap()
}

fn run(words: &[u32], state: &mut Frame) {
    let ram = GuestMemory::allocate(RAM_SIZE);
    assert!(matches!(
        program(words).run(state, &ram, QUANTUM).unwrap(),
        Exit::Hypercall
    ));
}

#[test]
fn shifted_operands_and_register_aliases() {
    let mut state = Frame::default();
    state.x[0] = 42;
    run(
        &[
            0x91400401, // add x1, x0, #1, lsl #12
            0xd1400822, // sub x2, x1, #2, lsl #12
            0xca020422, // eor x2, x1, x2, lsl #1
            HVC,
        ],
        &mut state,
    );
    assert_eq!(state.x[0], 42);
    assert_eq!(state.x[1], 42 + 4096);
    assert_eq!(state.x[2], (42 + 4096) ^ (42u64.wrapping_sub(4096) << 1));
}

#[test]
fn spills_survive_a_return_to_the_dispatcher() {
    let mut words = Vec::with_capacity(64);

    for reg in 0..31 {
        words.push(0xd2800000 | (reg + 1) << 5 | reg); // mov xi, #i+1
    }

    words.push(0x14000001); // b .+4

    for reg in 0..31 {
        words.push(0x91000400 | reg << 5 | reg); // add xi, xi, #1
    }

    words.push(HVC);
    let code = program(&words);
    let ram = GuestMemory::allocate(RAM_SIZE);
    let mut state = Frame::default();

    assert!(matches!(
        code.run(&mut state, &ram, 32).unwrap(),
        Exit::Yield
    ));
    assert_eq!((state.remaining, state.pc), (0, 128));

    for reg in 0..31 {
        assert_eq!(state.x[reg], (reg + 1) as u64);
    }

    assert!(matches!(
        code.run(&mut state, &ram, 32).unwrap(),
        Exit::Hypercall
    ));

    for reg in 0..31 {
        assert_eq!(state.x[reg], (reg + 2) as u64);
    }
}

#[test]
fn nzcv_and_word_zero_extension() {
    for (op, left, right, expected, flags) in [
        (0x2b020023, u64::MAX, 1, 0, [0, 1, 1, 0]), // adds w3, w1, w2
        (0x2b020023, 0x7fff_ffff, 1, 0x8000_0000, [1, 0, 0, 1]),
        (0x6b020023, 0, 1, 0xffff_ffff, [1, 0, 0, 0]), // subs w3, w1, w2
        (0xab020023, u64::MAX, 1, 0, [0, 1, 1, 0]),    // adds x3, x1, x2
        (0xeb020023, 1 << 63, 1, i64::MAX as u64, [0, 0, 1, 1]), // subs x3, x1, x2
        (0xeb020023, 0, 0, 0, [0, 1, 1, 0]),
    ] {
        let mut state = Frame::default();
        state.x[1] = left;
        state.x[2] = right;
        run(&[op, HVC], &mut state);
        assert_eq!((state.x[3], state.nzcv), (expected, flags));
    }
}

#[test]
fn arithmetic_with_carry_and_borrow() {
    for (op, left, carry, expected, flags) in [
        (0xba020023, u64::MAX, 1, 0, [0, 1, 1, 0]), // adcs x3, x1, x2
        (0x3a020023, 0x7fff_ffff, 1, 0x8000_0000, [1, 0, 0, 1]),
        (0xfa020023, 0, 0, u64::MAX, [1, 0, 0, 0]), // sbcs x3, x1, x2
        (0x7a020023, 0x8000_0000, 0, 0x7fff_ffff, [0, 0, 1, 1]),
        (0xfa020023, 0, 1, 0, [0, 1, 1, 0]),
        (0x9a020023, 5, 1, 6, [1, 0, 1, 1]), // adc preserves NZCV
        (0x5a020023, 0, 0, 0xffff_ffff, [1, 0, 0, 1]),
    ] {
        let mut state = Frame::default();
        state.x[1] = left;
        state.nzcv = [1, 0, carry, 1];
        run(&[op, HVC], &mut state);
        assert_eq!((state.x[3], state.nzcv), (expected, flags));
    }
}

#[test]
fn bitfield_insert_preserves_unselected_bits() {
    for (word, expected) in [
        (0xb3601c23, 0x1122_33cd_5566_7788), // bfi x3, x1, #32, #8
        (0x33083c23, 0x5566_77ab),           // bfxil w3, w1, #8, #8
        (0xb3703c63, 0x1122_3344_7788_7788), // bfi x3, x3, #16, #16
    ] {
        let mut state = Frame::default();
        state.x[1] = 0xabcd;
        state.x[3] = 0x1122_3344_5566_7788;
        state.nzcv = [1, 0, 1, 1];
        run(&[word, HVC], &mut state);
        assert_eq!((state.x[3], state.nzcv), (expected, [1, 0, 1, 1]));
    }
}

#[test]
fn every_condition_code() {
    let ram = GuestMemory::allocate(RAM_SIZE);
    for cond in 0..16 {
        let code = program(&[0x9a820024 | (cond << 12), HVC]); // csel x4, x1, x2, cond
        for flags in 0..16 {
            let (n, z, c, v) = (
                flags & 8 != 0,
                flags & 4 != 0,
                flags & 2 != 0,
                flags & 1 != 0,
            );
            let take = [
                z,
                !z,
                c,
                !c,
                n,
                !n,
                v,
                !v,
                c && !z,
                !c || z,
                n == v,
                n != v,
                !z && n == v,
                z || n != v,
                true,
                true,
            ];
            let mut state = Frame {
                nzcv: [n as u8, z as u8, c as u8, v as u8],
                ..Default::default()
            };
            state.x[1] = 1;
            state.x[2] = 2;
            assert!(matches!(
                code.run(&mut state, &ram, 2).unwrap(),
                Exit::Hypercall
            ));
            assert_eq!(
                state.x[4],
                if take[cond as usize] { 1 } else { 2 },
                "flags {flags}, cond {cond}"
            );
        }
    }
}

#[test]
fn memory_widths_and_stack_pointer() {
    let mut state = Frame::default();
    state.x[0] = DATA;
    state.x[1] = 0x1234_5678_aabb_ccdd;
    state.x[SP] = DATA;

    run(
        &[
            0x39000001, 0x39400002, // strb / ldrb
            0x79000401, 0x79400403, // strh / ldrh
            0xb9000401, 0xb9400404, // str / ldr word
            0x910003e1, // mov x1, sp
            0x9100403f, // add sp, x1, #16
            0xd10023ff, // sub sp, sp, #8
            HVC,
        ],
        &mut state,
    );
    assert_eq!(state.x[1..5], [DATA, 0xdd, 0xccdd, 0xaabb_ccdd]);
    assert_eq!(state.x[SP], DATA + 8);
}

#[test]
fn guarded_access_exits_before_side_effects() {
    let ram = GuestMemory::allocate(RAM_SIZE);
    for (op, address) in [
        (0xf8008401, DATA - 1), // str x1, [x0], #8
        (0xf8008401, RAM_SIZE as u64 - 7),
        (0xa8810801, RAM_SIZE as u64 - 8), // stp x1, x2, [x0], #16
        (0xf8408403, u64::MAX),            // ldr x3, [x0], #8
        (0xf8408403, crate::UART),
    ] {
        let mut state = Frame::default();
        state.x[..4].copy_from_slice(&[address, 10, 20, 30]);
        let before = state.x;
        assert!(matches!(
            program(&[op, HVC]).run(&mut state, &ram, 2).unwrap(),
            Exit::Memory
        ));
        assert_eq!(state.x, before);
        assert_eq!((state.pc, state.remaining, state.fast_memory), (0, 1, 0));
        assert_eq!(ram.read_plain::<u64>(RAM_SIZE as u64 - 8).unwrap(), 0);
    }
}

#[test]
fn indirect_edges_and_fuel_are_checked() {
    let ram = GuestMemory::allocate(RAM_SIZE);
    let code = program(&[0xd63f0020, HVC, 0xd65f03c0]); // blr x1 / hvc / ret
    for target in [2, 12, u64::MAX - 3] {
        let mut state = Frame::default();
        state.x[1] = target;
        assert!(code.run(&mut state, &ram, 4).is_err());
    }
    let mut state = Frame::default();
    state.x[1] = 8;
    assert!(matches!(
        code.run(&mut state, &ram, 3).unwrap(),
        Exit::Hypercall
    ));
    assert_eq!((state.x[30], state.pc, state.remaining), (4, 4, 0));
    let mut state = Frame::default();
    assert!(matches!(
        program(&[0x14000000])
            .run(&mut state, &ram, QUANTUM)
            .unwrap(),
        Exit::Yield
    ));
    assert_eq!((state.pc, state.remaining), (0, 0));
}

#[test]
fn signed_loads_extend_to_the_destination_width() {
    let mut state = Frame::default();
    state.x[0] = DATA;
    state.x[1] = 0x8000_ffff;
    run(
        &[
            0xb9000001, // str w1,[x0]
            0x39800002, // ldrsb x2,[x0]
            0x79c00003, // ldrsh w3,[x0]
            0xb9800004, // ldrsw x4,[x0]
            HVC,
        ],
        &mut state,
    );
    assert_eq!(
        state.x[2..5],
        [u64::MAX, u32::MAX as u64, 0xffff_ffff_8000_ffff]
    );
}

#[test]
fn extract_and_rotate_preserve_flags() {
    for width in [32, 64] {
        let opcode = if width == 64 { 0x93c00000 } else { 0x13800000 };
        let mask = u64::MAX >> (64 - width);

        for amount in 0..width {
            for rm in [1, 2, 31] {
                let mut state = Frame {
                    nzcv: [1, 0, 1, 1],
                    ..Default::default()
                };
                state.x[1] = 0xff013589cc789d6a;
                state.x[2] = 0x713479ab87120954;

                let low = if rm == 31 { 0 } else { state.x[rm as usize] & mask };
                let pair = (u128::from(state.x[1]) << width) | u128::from(low);
                let word = opcode | rm << 16 | amount << 10 | 0x21;
                run(&[word, HVC], &mut state);
                assert_eq!(state.x[1], (pair >> amount) as u64 & mask);
                assert_eq!(state.nzcv, [1, 0, 1, 1]);
            }
        }
    }

    for bad in [0x13c00000, 0x13808000, 0x93800000] {
        assert!(crate::decode::decode(bad, 0).is_err());
    }
}

#[test]
fn register_shifts_and_high_products_preserve_frame_and_flags() {
    for wide in [false, true] {
        for amount in [0u64, 1, 7, 31, 32, 63, 64, 127, u64::MAX] {
            let mut f = Frame::default();
            let x = 0x9aa5_db83_8412_3456u64;
            f.x[0] = x;
            f.x[1] = amount;
            f.nzcv = [1, 0, 1, 0];
            let base = if wide { 0x9ac12000 } else { 0x1ac12000 };
            run(
                &[
                    base | 2,
                    base | 0x403,
                    base | 0x804,
                    base | 0xc05,
                    0x9bc17c06,
                    0x9b417c07,
                    base,
                    HVC,
                ],
                &mut f,
            );
            let n = amount as u32;
            let expected = if wide {
                [
                    x.wrapping_shl(n),
                    x.wrapping_shr(n),
                    (x as i64).wrapping_shr(n) as u64,
                    x.rotate_right(n),
                ]
            } else {
                let x = x as u32;
                [
                    x.wrapping_shl(n),
                    x.wrapping_shr(n),
                    (x as i32).wrapping_shr(n) as u32,
                    x.rotate_right(n),
                ]
                .map(u64::from)
            };
            assert_eq!(f.x[2..6], expected);
            assert_eq!(f.x[0], expected[0]);
            assert_eq!(f.x[6], ((x as u128 * amount as u128) >> 64) as u64);
            assert_eq!(
                f.x[7],
                ((x as i64 as i128 * amount as i64 as i128) >> 64) as u64
            );
            assert_eq!(f.nzcv, [1, 0, 1, 0]);
        }
    }
}
