//! Single-step cold-boot reference path. No code generation, chaining, fast
//! memory or cached instruction translations. Use the architecture helpers
//! for memory, exceptions, system instructions, PAC and vector operations.
use super::{Access, Fault, Frame, Stop, Vp, scalar::condition};
use crate::decode::{Alu, Instruction, Op, Operand, Test, ZERO, decode};
use anyhow::{Result, ensure};
use guestmem::GuestMemory;

impl Vp {
    pub(super) fn reference_step(&mut self, ram: &GuestMemory) -> Result<Stop> {
        let pc = self.frame.pc;
        ensure!(pc & 3 == 0, "unaligned reference PC {pc:#x}");
        let pa = match self.mmu.walk(ram, pc, self.user(), Access::Fetch) {
            Ok(pa) => pa,
            Err(fault) => return Ok(Stop::Fault(fault)),
        };
        let Some(offset) = self.mmu.board.offset(pa, 4, Access::Fetch) else {
            return Ok(Stop::Fault(Fault::external(pc, Access::Fetch)));
        };
        let word = ram.read_plain::<u32>(offset)?;
        self.frame.remaining = super::QUANTUM - 1;

        if word & 0xfffffc1f == 0xd65f0000 {
            // RET does not update the branch type.
            self.frame.pc = self.read(word >> 5 & 31);
            return Ok(Stop::Dispatch);
        }

        if let Ok(instruction) = decode(word, pc)
            && scalar_step(&mut self.frame, instruction)
        {
            return Ok(Stop::Dispatch);
        }

        Ok(Stop::Assist(word))
    }
}

fn shift(value: u64, kind: u32, amount: u32, width: u32) -> u64 {
    match kind {
        0 => value << amount,
        1 => value >> amount,
        2 if width == 32 => ((value as i32) >> amount) as u64,
        2 => ((value as i64) >> amount) as u64,
        _ if width == 32 => (value as u32).rotate_right(amount) as u64,
        _ => value.rotate_right(amount),
    }
}

fn scalar_step(frame: &mut Frame, instruction: Instruction) -> bool {
    let Instruction { wide, rd, rn, op } = instruction;
    let width = if wide { 64u32 } else { 32 };
    let mask = u64::MAX >> (64 - width);
    let sign = 1u64 << (width - 1);
    let read = |reg: usize| if reg == ZERO { 0 } else { frame.x[reg] & mask };
    let lhs = read(rn);
    let next = frame.pc.wrapping_add(4);

    let result = match op {
        Op::Constant(value) => value,
        Op::Keep { shift, value } => (read(rd) & !(0xffffu64 << shift)) | value,
        Op::Binary(alu, operand, flags) => {
            let rhs = match operand {
                Operand::Immediate(value) => value,
                Operand::Shift {
                    reg,
                    kind,
                    amount,
                    invert,
                } => {
                    let value = shift(read(reg), kind, amount, width);
                    if invert { !value } else { value }
                }
                Operand::Extend {
                    reg,
                    bits,
                    signed,
                    amount,
                } => {
                    let aligned = read(reg) << (64 - bits);
                    let extended = if signed {
                        ((aligned as i64) >> (64 - bits)) as u64
                    } else {
                        aligned >> (64 - bits)
                    };
                    extended << amount
                }
            } & mask;
            match alu {
                Alu::Add | Alu::Sub => {
                    let sub = matches!(alu, Alu::Sub);
                    add(
                        &mut frame.nzcv,
                        lhs,
                        if sub { !rhs & mask } else { rhs },
                        sub,
                        flags,
                        width,
                    )
                }
                Alu::And | Alu::Or | Alu::Xor => {
                    let value = match alu {
                        Alu::And => lhs & rhs,
                        Alu::Or => lhs | rhs,
                        _ => lhs ^ rhs,
                    };
                    if flags {
                        frame.nzcv = [(value & sign != 0) as u8, (value == 0) as u8, 0, 0];
                    }
                    value
                }
            }
        }
        Op::Carry { rm, sub, flags } => {
            let rhs = read(rm);
            let carry = frame.nzcv[2] != 0;
            add(
                &mut frame.nzcv,
                lhs,
                if sub { !rhs & mask } else { rhs },
                carry,
                flags,
                width,
            )
        }
        Op::VariableShift { rm, kind } => shift(lhs, kind, read(rm) as u32 & (width - 1), width),
        Op::MultiplyHigh { rm, signed } => {
            if signed {
                ((lhs as i64 as i128 * read(rm) as i64 as i128) >> 64) as u64
            } else {
                ((lhs as u128 * read(rm) as u128) >> 64) as u64
            }
        }
        Op::Extract { rm, amount } => {
            let pair = ((lhs as u128) << width) | read(rm) as u128;
            (pair >> amount) as u64
        }
        Op::BitField {
            right,
            left,
            bits,
            signed,
            insert,
        } => {
            let field = u64::MAX >> (64 - bits);
            let mut value = (lhs >> right) & field;
            if signed && value >> (bits - 1) != 0 {
                value |= !field;
            }
            let keep = if insert {
                read(rd) & !(field << left)
            } else {
                0
            };
            keep | (value << left)
        }
        Op::Multiply { rm, ra, sub } => {
            let product = lhs.wrapping_mul(read(rm));
            if sub {
                read(ra).wrapping_sub(product)
            } else {
                read(ra).wrapping_add(product)
            }
        }
        Op::Select {
            rm,
            cond,
            invert,
            increment,
        } => {
            if condition(frame.nzcv, cond) {
                lhs
            } else {
                let rhs = read(rm);
                (if invert { !rhs } else { rhs }).wrapping_add(increment as u64)
            }
        }
        Op::Branch { target, test, link } => {
            let taken = match test {
                Test::Always => true,
                Test::Condition(cond) => condition(frame.nzcv, cond),
                Test::Compare(nonzero) => (lhs != 0) == nonzero,
                Test::Bit(index, set) => (lhs & (1u64 << index) != 0) == set,
            };
            if link {
                frame.x[30] = next;
            }
            frame.pc = if taken { target } else { next };
            return true;
        }
        Op::Nop => {
            frame.pc = next;
            return true;
        }
        Op::Indirect { .. } | Op::Memory(_) | Op::Hypercall | Op::Break => return false,
    };
    if rd != ZERO {
        frame.x[rd] = result & mask;
    }

    frame.pc = next;
    true
}

fn add(nzcv: &mut [u8; 4], lhs: u64, rhs: u64, carry: bool, flags: bool, width: u32) -> u64 {
    let sum = u128::from(lhs) + u128::from(rhs) + u128::from(carry);
    let result = sum as u64 & (u64::MAX >> (64 - width));

    if flags {
        let sign = 1u64 << (width - 1);
        *nzcv = [
            (result & sign != 0) as u8,
            (result == 0) as u8,
            (sum >> width) as u8,
            ((lhs ^ result) & (rhs ^ result) & sign != 0) as u8,
        ];
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn arithmetic_flags_and_control_flow() {
        let mut frame = Frame::default();
        frame.x[0] = 0x7fff_ffff;

        // ADDS w0,w0,#1; B.VS +8
        for word in [0x31000400, 0x54000046] {
            let instruction = decode(word, frame.pc).unwrap();
            assert!(scalar_step(&mut frame, instruction));
        }

        let state = (frame.pc, frame.x[0], frame.nzcv);
        assert_eq!(state, (12, 0x80000000, [1, 0, 0, 1]));
        assert_eq!(add(&mut frame.nzcv, u64::MAX, 0, true, true, 64), 0);
        assert_eq!(frame.nzcv, [0, 1, 1, 0]);
    }
}
