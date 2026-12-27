//! Scalar A64 instructions shared by both translation paths. Resolve register 31
//! here, where the encoding determines whether it denotes SP or the zero register.

use anyhow::{Result, bail, ensure};

pub const SP: usize = 31;
pub const ZERO: usize = 32;

#[derive(Clone, Copy, Debug)]
pub enum Operand {
    Immediate(u64),
    Shift {
        reg: usize,
        kind: u32,
        amount: u32,
        invert: bool,
    },
    Extend {
        reg: usize,
        bits: u32,
        signed: bool,
        amount: u32,
    },
}

impl Operand {
    pub fn reg(self) -> usize {
        match self {
            Self::Immediate(_) => ZERO,
            Self::Shift { reg, .. } | Self::Extend { reg, .. } => reg,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Alu {
    Add,
    Sub,
    And,
    Or,
    Xor,
}

#[derive(Clone, Copy, Debug)]
pub struct Memory {
    pub load: bool,
    pub signed: bool,
    pub size: u32,
    pub offset: Operand,
    pub writeback: i32,
    pub pair: Option<usize>,
}

impl Memory {
    pub fn bytes(self) -> u32 {
        self.size * if self.pair.is_some() { 2 } else { 1 }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Test {
    Always,
    Compare(bool),
    Bit(u32, bool),
    Condition(u32),
}

#[derive(Clone, Copy, Debug)]
pub enum Op {
    Constant(u64),
    Keep {
        shift: u32,
        value: u64,
    },
    Binary(Alu, Operand, bool),
    Carry {
        rm: usize,
        sub: bool,
        flags: bool,
    },
    VariableShift {
        rm: usize,
        kind: u32,
    },
    MultiplyHigh {
        rm: usize,
        signed: bool,
    },
    Extract {
        rm: usize,
        amount: u32,
    },
    BitField {
        right: u32,
        left: u32,
        bits: u32,
        signed: bool,
        insert: bool,
    },
    Multiply {
        rm: usize,
        ra: usize,
        sub: bool,
    },
    Select {
        rm: usize,
        cond: u32,
        invert: bool,
        increment: bool,
    },
    Memory(Memory),
    Branch {
        target: u64,
        test: Test,
        link: bool,
    },
    Indirect {
        link: bool,
    },
    Hypercall,
    Break,
    Nop,
}

#[derive(Clone, Copy, Debug)]
pub struct Instruction {
    pub wide: bool,
    pub rd: usize,
    pub rn: usize,
    pub op: Op,
}

impl Instruction {
    // Count uses across the entire translation unit, including implicitly
    // read and written registers. Excess registers live in the VP frame.
    pub fn registers(self) -> [usize; 4] {
        let extra = match self.op {
            Op::Binary(_, rhs, _) => [rhs.reg(), ZERO],
            Op::Memory(memory) => [memory.offset.reg(), memory.pair.unwrap_or(ZERO)],
            Op::Multiply { rm, ra, .. } => [rm, ra],
            Op::VariableShift { rm, .. }
            | Op::MultiplyHigh { rm, .. }
            | Op::Carry { rm, .. }
            | Op::Select { rm, .. }
            | Op::Extract { rm, .. } => [rm, ZERO],
            Op::Branch { link: true, .. } | Op::Indirect { link: true } => [30, ZERO],
            _ => [ZERO, ZERO],
        };
        [self.rd, self.rn, extra[0], extra[1]]
    }
}

pub(crate) fn zero(reg: usize) -> usize {
    if reg == SP { ZERO } else { reg }
}

fn signed(value: u32, bits: u32) -> i32 {
    ((value << (32 - bits)) as i32) >> (32 - bits)
}

fn extend(reg: usize, option: u32, amount: u32) -> Operand {
    Operand::Extend {
        reg: zero(reg),
        bits: 8 << (option & 3),
        signed: option & 4 != 0,
        amount,
    }
}

// A logical immediate repeats one rotated run of ones at a power-of-two width.
fn mask(raw: u32, wide: bool) -> Result<u64> {
    let high = (raw >> 22) & 1;
    let imms = (raw >> 10) & 63;
    let encoded = (high << 6) | (!imms & 63);
    ensure!(encoded >= 2 && (wide || high == 0), "invalid logical immediate");

    let width = 1u32 << encoded.ilog2();
    let ones = (imms & (width - 1)) + 1;
    ensure!(ones < width, "invalid all-ones immediate");

    let mut value = (1u64 << ones) - 1;
    let mut step = width;

    while step < 64 {
        value |= value << step;
        step *= 2;
    }

    Ok(value.rotate_right((raw >> 16) & (width - 1)))
}

// Return the effective address offset and the base register update separately.
// Post-indexed transfers use the original base for the access.
pub(super) fn memory_offset(raw: u32, pair: bool, size: u32) -> Result<(Operand, i32)> {
    if !pair && raw & (1 << 24) != 0 {
        let immediate = (raw >> 10) & 4095;
        return Ok((Operand::Immediate(u64::from(immediate * size)), 0));
    }

    if !pair && raw & (1 << 21) != 0 {
        let option = (raw >> 13) & 7;
        let mode = (raw >> 10) & 3;
        ensure!(option & 2 != 0 && mode == 2, "invalid indexed load/store");

        let rm = ((raw >> 16) & 31) as usize;
        let shift = if raw & (1 << 12) != 0 { size.ilog2() } else { 0 };
        return Ok((extend(rm, option, shift), 0));
    }

    let (mode, delta) = if pair {
        ((raw >> 23) & 3, signed(raw >> 15, 7) * size as i32)
    } else {
        ((raw >> 10) & 3, signed(raw >> 12, 9))
    };
    ensure!(pair || mode != 2, "unprivileged access unsupported");

    let writeback = if mode & 1 != 0 { delta } else { 0 };
    let offset = if mode == 1 { 0 } else { delta as u64 };
    Ok((Operand::Immediate(offset), writeback))
}

pub fn decode(raw: u32, pc: u64) -> Result<Instruction> {
    let wide = raw >> 31 != 0;
    let width = if wide { 64 } else { 32 };
    let bit = |index: u32| raw & (1u32 << index) != 0;
    let reg = |shift: u32| ((raw >> shift) & 31) as usize;
    let (rd, rn, rm) = (reg(0), reg(5), reg(16));
    let make = |rd, rn, op| Ok(Instruction { wide, rd, rn, op });
    let target = |offset: i32| pc.wrapping_add_signed(i64::from(offset) * 4);
    let branch = |rn, test, offset, link| {
        make(
            ZERO,
            rn,
            Op::Branch {
                target: target(offset),
                test,
                link,
            },
        )
    };
    let amount = (raw >> 10) & 63;
    let kind = (raw >> 22) & 3;
    let imm12 = (raw >> 10) & 4095;
    let opc = (raw >> 29) & 3;
    let shift = |invert| Operand::Shift {
        reg: zero(rm),
        kind,
        amount,
        invert,
    };
    let flags = bit(29);

    match raw {
        0xd4000002 => make(ZERO, ZERO, Op::Hypercall),
        // BTI is a hint on this CPU. Prefetch has no architectural data result.
        0xd503201f | 0xd503241f | 0xd503245f | 0xd503249f | 0xd50324df => make(ZERO, ZERO, Op::Nop),
        _ if raw & 0xffc00000 == 0xf9800000 || raw >> 24 == 0xd8 => make(ZERO, ZERO, Op::Nop),
        _ if raw & 0x7fa00000 == 0x13800000 => {
            ensure!(bit(22) == wide && amount < width, "invalid EXTR");
            make(
                zero(rd),
                zero(rn),
                Op::Extract {
                    rm: zero(rm),
                    amount,
                },
            )
        }
        _ if raw & 0xffe0001f == 0xd4200000 => make(ZERO, ZERO, Op::Break),
        _ if raw & 0x7c000000 == 0x14000000 => branch(ZERO, Test::Always, signed(raw, 26), wide),
        _ if raw & 0x7e000000 == 0x34000000 => {
            branch(zero(rd), Test::Compare(bit(24)), signed(raw >> 5, 19), false)
        }
        _ if raw & 0x7e000000 == 0x36000000 => {
            let index = (raw >> 26 & 32) | (raw >> 19 & 31);
            branch(zero(rd), Test::Bit(index, bit(24)), signed(raw >> 5, 14), false)
        }
        _ if raw & 0xff000010 == 0x54000000 => {
            branch(ZERO, Test::Condition(raw & 15), signed(raw >> 5, 19), false)
        }
        _ if matches!(raw & 0xfffffc1f, 0xd61f0000 | 0xd63f0000 | 0xd65f0000) => {
            make(ZERO, zero(rn), Op::Indirect { link: bit(21) })
        }
        _ if raw & 0x1f000000 == 0x10000000 => {
            let offset = i64::from(signed(((raw >> 5 & 0x7ffff) << 2) | (raw >> 29 & 3), 21));
            let addr = if wide {
                (pc & !4095).wrapping_add_signed(offset << 12)
            } else {
                pc.wrapping_add_signed(offset)
            };
            Ok(Instruction {
                wide: true,
                rd: zero(rd),
                rn: ZERO,
                op: Op::Constant(addr),
            })
        }
        _ if raw & 0x1f800000 == 0x12800000 && opc != 1 => {
            let shift = ((raw >> 21) & 3) * 16;
            ensure!(shift < width, "invalid wide move");
            let value = u64::from(raw >> 5 & 65535) << shift;
            let op = match opc {
                0 => Op::Constant(!value),
                2 => Op::Constant(value),
                _ => Op::Keep { shift, value },
            };
            make(zero(rd), ZERO, op)
        }
        // ADD/SUB including CMP, CMN and stack adjustments.
        _ if raw & 0x1f800000 == 0x11000000 || raw & 0x1f000000 == 0x0b000000 => {
            let (allow_sp, rhs) = if bit(28) {
                let shift = if bit(22) { 12 } else { 0 };
                (true, Operand::Immediate(u64::from(imm12) << shift))
            } else if bit(21) {
                ensure!(kind == 0 && amount & 7 <= 4, "invalid extended add/sub");
                (true, extend(rm, amount >> 3, amount & 7))
            } else {
                ensure!(kind != 3 && amount < width, "invalid arithmetic shift");
                (false, shift(false))
            };

            let op = if bit(30) { Alu::Sub } else { Alu::Add };
            let dest = if allow_sp && !flags { rd } else { zero(rd) };
            let source = if allow_sp { rn } else { zero(rn) };
            make(dest, source, Op::Binary(op, rhs, flags))
        }
        _ if raw & 0x1f800000 == 0x12000000 || raw & 0x1f000000 == 0x0a000000 => {
            let rhs = if bit(28) {
                Operand::Immediate(mask(raw, wide)?)
            } else {
                ensure!(amount < width, "invalid logical shift");
                shift(bit(21))
            };
            let op = [Alu::And, Alu::Or, Alu::Xor, Alu::And][opc as usize];
            let dest = if bit(28) && opc != 3 { rd } else { zero(rd) };
            make(dest, zero(rn), Op::Binary(op, rhs, opc == 3))
        }
        _ if raw & 0x1fe0fc00 == 0x1a000000 => make(
            zero(rd),
            zero(rn),
            Op::Carry {
                rm: zero(rm),
                sub: bit(30),
                flags: bit(29),
            },
        ),
        _ if raw & 0x1f800000 == 0x13000000 && opc != 3 => {
            let rotation = raw >> 16 & 63;
            ensure!(
                bit(22) == wide && rotation < width && amount < width,
                "invalid bit field"
            );
            let (right, left, bits) = if rotation <= amount {
                (rotation, 0, amount + 1 - rotation)
            } else {
                (0, width - rotation, amount + 1)
            };
            make(
                zero(rd),
                zero(rn),
                Op::BitField {
                    right,
                    left,
                    bits,
                    signed: opc == 0,
                    insert: opc == 1,
                },
            )
        }
        _ if raw & 0x7fe0f000 == 0x1ac02000 => make(
            zero(rd),
            zero(rn),
            Op::VariableShift {
                rm: zero(rm),
                kind: raw >> 10 & 3,
            },
        ),
        _ if raw & 0xff60fc00 == 0x9b407c00 => make(
            zero(rd),
            zero(rn),
            Op::MultiplyHigh {
                rm: zero(rm),
                signed: !bit(23),
            },
        ),
        _ if raw & 0x7fe00000 == 0x1b000000 => make(
            zero(rd),
            zero(rn),
            Op::Multiply {
                rm: zero(rm),
                ra: zero(reg(10)),
                sub: bit(15),
            },
        ),
        _ if raw & 0x3fe00800 == 0x1a800000 => make(
            zero(rd),
            zero(rn),
            Op::Select {
                rm: zero(rm),
                cond: amount >> 2,
                invert: bit(30),
                increment: bit(10),
            },
        ),
        // Integer LDP/STP, LDPSW, LDR/STR (including byte/halfword) with immediate,
        // register, pre- or post-indexed addressing. No SIMD or atomics.
        _ if matches!(raw & 0x3e000000, 0x28000000 | 0x38000000) => {
            let pair = !bit(28);
            // LDPSW sets bit 30 and the load bit. Single signed loads use
            // bit 23 for sign extension and bit 22 for the destination width.
            let signed_load = if pair { bit(30) } else { bit(23) };
            let load = bit(22) || (!pair && signed_load);
            let size = if pair {
                if wide { 8 } else { 4 }
            } else {
                1 << (raw >> 30)
            };
            let (offset, writeback) = memory_offset(raw, pair, size)?;
            let second = pair.then(|| zero(reg(10)));

            ensure!(
                !signed_load || size < 4 || (size == 4 && bit(22) == pair),
                "reserved load or prefetch"
            );
            ensure!(!load || second != Some(zero(rd)), "overlapping load pair");
            ensure!(
                writeback == 0 || rn == SP || (rd != rn && second != Some(rn)),
                "overlapping writeback"
            );

            Ok(Instruction {
                wide: if signed_load {
                    pair || !bit(22)
                } else {
                    size == 8
                },
                rd: zero(rd),
                rn,
                op: Op::Memory(Memory {
                    load,
                    signed: signed_load,
                    size,
                    offset,
                    writeback,
                    pair: second,
                }),
            })
        }
        _ => bail!("unsupported A64 instruction {raw:#010x} at {pc:#x}"),
    }
}
