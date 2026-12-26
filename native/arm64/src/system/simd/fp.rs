//! A64 scalar and Advanced SIMD floating-point decode. Source registers are
//! snapshotted before computing any lanes, including indexed and high forms.
use super::float::{BF, D, Env, Format, H, Op, Round, S};
use super::{FPCR, FPCR_AHP, FPSR, Vp, fp_immediate, write_half};
use crate::system::scalar::condition;
use anyhow::{Result, bail, ensure};
use std::cmp::Ordering;

fn scalar_format(field: u32) -> Result<Format> {
    match field & 3 {
        0 => Ok(S),
        1 => Ok(D),
        3 => Ok(H),
        _ => bail!("reserved FP type"),
    }
}

fn lanes(w: u32, f: Format) -> Result<u32> {
    let q = w & (1 << 30) != 0;
    let scalar = w & (1 << 28) != 0;
    ensure!(q || (!scalar && f.bits < 64), "reserved SIMD width");
    let width = if q { 128 } else { 64 };
    Ok(if scalar { 1 } else { width / f.bits })
}

fn map_lanes(f: Format, count: u32, mut op: impl FnMut(u32) -> u64) -> u128 {
    let mut result = 0;
    for i in 0..count {
        result |= u128::from(op(i)) << (f.bits * i);
    }
    result
}

fn int_value(value: u64, width: u32, unsigned: bool) -> i128 {
    let shift = 64 - width;
    if unsigned {
        i128::from(value & (u64::MAX >> shift))
    } else {
        i128::from(((value << shift) as i64) >> shift)
    }
}

fn conversion_mode(op: u32) -> Result<Round> {
    match op {
        0 => Ok(Round::Even),
        4 => Ok(Round::Away),
        8 => Ok(Round::Up),
        16 => Ok(Round::Down),
        24 => Ok(Round::Zero),
        _ => bail!("reserved FP conversion"),
    }
}

impl Vp {
    fn fp_env(&self) -> Env {
        Env {
            ctrl: self.regs.get(&FPCR).copied().unwrap_or(0),
            flags: 0,
        }
    }

    // Check enabled exceptions before writing any register or condition flags.
    fn fp_commit(&mut self, env: &Env) -> Result<()> {
        if env.flags == 0 {
            return Ok(());
        }

        ensure!(env.ctrl & (env.flags << 8) == 0, "unsupported enabled FP exception");
        *self.regs.entry(FPSR).or_default() |= env.flags;
        Ok(())
    }

    pub(super) fn scalar_fp(&mut self, w: u32, a: u128, b: u128) -> Result<()> {
        let rd = w & 31;
        let f = scalar_format(w >> 22)?;
        let x = f.lane(a, 0);
        let y = f.lane(b, 0);
        let mut env = self.fp_env();

        let result = match w & 0xfffffc00 {
            0x1e634000 => env.convert(S, BF, S.lane(a, 0), env.rounding()),
            0x1e7e0000 => {
                let (value, exact) = env.javascript_int(x);
                self.fp_commit(&env)?;
                self.write(rd, value.into());
                self.frame.nzcv = [0, u8::from(exact), 0, 0];
                return Ok(());
            }
            _ if w & 0xff200c00 == 0x1e200400 || w & 0xff20fc07 == 0x1e202000 => {
                // FCCMP/E only inspect their operands on the taken path.
                if w & 0x400 != 0 && !condition(self.frame.nzcv, w >> 12 & 15) {
                    self.frame.nzcv = std::array::from_fn(|i| (w >> (3 - i) & 1) as u8);
                    return Ok(());
                }

                let zero = w & 0x408 == 8;
                ensure!(!zero || w & 0x1f0000 == 0, "reserved FCMP immediate");
                let order = env.compare(f, x, if zero { 0 } else { y }, w & 16 != 0);
                self.fp_commit(&env)?;
                self.frame.nzcv = match order {
                    Some(Ordering::Less) => [1, 0, 0, 0],
                    Some(Ordering::Equal) => [0, 1, 1, 0],
                    Some(Ordering::Greater) => [0, 0, 1, 0],
                    None => [0, 0, 1, 1],
                };
                return Ok(());
            }
            _ if w & 0xff200c00 == 0x1e200c00 => {
                if condition(self.frame.nzcv, w >> 12 & 15) {
                    x
                } else {
                    y
                }
            }
            _ if w >> 24 == 0x1f => {
                // FMADD, FMSUB, FNMADD, FNMSUB negate before rounding.
                let acc = f.lane(self.frame.vectors[(w >> 10 & 31) as usize], 0);
                let negate = w & (1 << 21) != 0;
                let subtract = w & 0x8000 != 0;
                let op = if negate != subtract { Op::Fms } else { Op::Fma };
                env.eval(f, op, x, y, if negate { acc ^ f.sign } else { acc })
            }
            _ if w & 0xff200c00 == 0x1e200800 => {
                let op = match w >> 12 & 15 {
                    0 => Op::Mul,
                    1 => Op::Div,
                    2 => Op::Add,
                    3 => Op::Sub,
                    4 => Op::Max,
                    5 => Op::Min,
                    6 => Op::MaxNum,
                    7 => Op::MinNum,
                    8 => Op::NegMul,
                    _ => bail!("reserved binary FP operation"),
                };
                env.eval(f, op, x, y, 0)
            }
            _ if w & 0xff201fe0 == 0x1e201000 => {
                let value = fp_immediate(w >> 13 & 255);
                env.convert(D, f, value.to_bits(), Round::Even)
            }
            _ if w & 0xff207c00 == 0x1e204000 => env.scalar_unary(w, f, x)?,
            _ if w & 0x7f000000 == 0x1e000000 => {
                let width = if w >> 31 != 0 { 64 } else { 32 };
                let unsigned = w & (1 << 16) != 0;
                let op = w >> 16 & 30;
                let scale = if w & (1 << 21) == 0 {
                    ensure!(matches!(op, 2 | 24), "reserved fixed-point conversion");
                    let shift = 64 - (w >> 10 & 63);
                    ensure!(shift <= width, "invalid fixed-point scale");
                    shift as i32
                } else {
                    ensure!(w & 0xfc00 == 0, "reserved scalar conversion");
                    0
                };

                if op != 2 {
                    let mode = conversion_mode(op)?;
                    let value = env.float_to_integer(f, x, width, unsigned, mode, scale);
                    self.fp_commit(&env)?;
                    self.write(rd, value);
                    return Ok(());
                }

                let source = self.read(w >> 5 & 31);
                env.integer_to_float(f, int_value(source, width, unsigned), scale)
            }
            _ => bail!("unsupported FP/SIMD instruction {w:#010x}"),
        };

        self.fp_commit(&env)?;
        self.frame.vectors[rd as usize] = result.into();
        Ok(())
    }

    pub(super) fn vector_fp(&mut self, w: u32, a: u128, b: u128) -> Result<u128> {
        // Indexed half-precision SIMD borrows bit 20 from Rm.
        let indexed_long = matches!(w & 0xbfc0b400, 0x0f800000 | 0x2f808000);
        let b = if w & 0x8fc00400 == 0x0f000000 || indexed_long {
            self.frame.vectors[(w >> 16 & 15) as usize]
        } else {
            b
        };
        let dst = self.frame.vectors[(w & 31) as usize];
        let mut env = self.fp_env();
        let result = env.vector(w, a, b, dst, indexed_long)?;
        self.fp_commit(&env)?;
        Ok(result)
    }
}

impl Env {
    fn scalar_unary(&mut self, w: u32, f: Format, x: u64) -> Result<u64> {
        let op = w >> 15 & 63;
        let result = match op {
            0 => x,
            1 => f.abs(x),
            2 => x ^ f.sign,
            3 => self.eval(f, Op::Sqrt, x, 0, 0),
            4 | 5 | 7 => {
                let to = scalar_format(op)?;
                let half = f == H || to == H;
                let supported = !half || self.ctrl & FPCR_AHP == 0;
                ensure!(f != to && supported, "invalid or unsupported FCVT format");
                self.convert(f, to, x, self.rounding())
            }
            8..=12 | 14 | 15 => {
                let mode = match op {
                    8 => Round::Even,
                    9 => Round::Up,
                    10 => Round::Down,
                    11 => Round::Zero,
                    12 => Round::Away,
                    _ => self.rounding(),
                };
                self.eval(f, Op::Integral(mode, op == 14), x, 0, 0)
            }
            16..=19 if f != H => {
                let width = if op < 18 { 32 } else { 64 };
                self.round_in_range(f, x, width, op & 1 != 0)
            }
            _ => bail!("unsupported scalar FP operation {w:#010x}"),
        };
        Ok(result)
    }

    fn vector(&mut self, w: u32, a: u128, b: u128, dst: u128, indexed_long: bool) -> Result<u128> {
        use Op::*;
        let q = w & (1 << 30) != 0;
        let scalar = w & (1 << 28) != 0;
        let u = w & (1 << 29) != 0;
        let double = w & (1 << 22) != 0;
        let format = if double { D } else { S };
        let high = w & (1 << 23) != 0;
        let imm = (w >> 16) & 127;

        if w & 0xbffffc00 == 0x0ea16800 {
            let result = map_lanes(BF, 4, |i| {
                self.convert(S, BF, S.lane(a, i), self.rounding())
            });
            return Ok(write_half(dst, result, q));
        }

        if w & 0xbff8fc00 == 0x0f00fc00 {
            let imm = (w >> 11 & 0xe0) | (w >> 5 & 31);
            let v = self.convert(D, H, fp_immediate(imm).to_bits(), Round::Even);
            return Ok(map_lanes(H, lanes(w, H)?, |_| v));
        }

        if w & 0x9ffffc00 == 0x0ea1c800 {
            let minimum = if u { 128 } else { 256 };
            return Ok(map_lanes(S, lanes(w, S)?, |i| {
                let bin = S.lane(a, i) as u32 >> 23;
                if bin < minimum {
                    u32::MAX.into()
                } else {
                    u64::from(Self::estimate_bits(bin, u) << 23)
                }
            }));
        }

        if w & 0x9fbfec00 == 0x0e21e800 {
            let bits = if w & 0x1000 == 0 { 32 } else { 64 };
            return Ok(map_lanes(format, lanes(w, format)?, |i| {
                self.round_in_range(format, format.lane(a, i), bits, u)
            }));
        }

        // FMLAL / FMLSL: select a low or high half of the source vector,
        // widen both inputs and accumulate into single precision.
        if indexed_long || matches!(w & 0xbf60fc00, 0x0e20ec00 | 0x2e20cc00) {
            let count = lanes(w, S)?;
            let base = if u { count } else { 0 };
            let index = (w >> 9 & 4) | (w >> 20 & 3);
            let sub = if indexed_long { w & 0x4000 != 0 } else { high };
            let op = if sub { Fms } else { Fma };
            return Ok(map_lanes(S, count, |i| {
                let x = self.widen_half(H.lane(a, base + i));
                let y = self.widen_half(H.lane(b, if indexed_long { index } else { base + i }));
                self.eval(S, op, x, y, S.lane(dst, i))
            }));
        }

        let add = w & 0xbf20ec00 == 0x2e00e400;
        let indexed = w & 0xbf009400 == 0x2f001000;
        if add || indexed || w & 0xbf20e400 == 0x2e00c400 {
            return self.complex(w, a, b, dst, add, indexed);
        }

        // Floating-point narrowing and widening, including FCVTXN round-to-odd.
        if matches!(w & 0xbfbffc00, 0x0e216800 | 0x0e217800)
            || matches!(w & 0xfffffc00, 0x2e616800 | 0x6e616800 | 0x7e616800)
        {
            let wide = w & 0x1000 != 0;
            let (small, large) = if double { (S, D) } else { (H, S) };
            ensure!(double || self.ctrl & FPCR_AHP == 0, "alternative half precision");
            let mode = if u { Round::Odd } else { self.rounding() };
            let count = 128 / large.bits;
            if wide {
                let v = if q { a >> 64 } else { a };
                return Ok(map_lanes(large, count, |i| {
                    self.convert(small, large, small.lane(v, i), mode)
                }));
            }
            let result = map_lanes(small, if scalar { 1 } else { count }, |i| {
                self.convert(large, small, large.lane(a, i), mode)
            });
            return Ok(write_half(dst, result, q && !scalar));
        }

        // Fixed-point SCVTF/UCVTF and FCVTZS/FCVTZU.
        if matches!(w & 0x8f80fc00, 0x0f00e400 | 0x0f00fc00) && imm >= 16 {
            let f = if imm >= 64 {
                D
            } else if imm >= 32 {
                S
            } else {
                H
            };
            let count = lanes(w, f)?;
            let shift = (2 * f.bits - imm) as i32;
            return Ok(map_lanes(f, count, |i| {
                let x = f.lane(a, i);
                if w & 0x1000 == 0 {
                    self.integer_to_float(f, int_value(x, f.bits, u), shift)
                } else {
                    self.float_to_integer(f, x, f.bits, u, Round::Zero, shift)
                }
            }));
        }

        if w & 0x8f000000 == 0x0f000000 {
            // Indexed multiply. H uses M as the low register bank's index bit.
            let op = match w & 0x2000f400 {
                0x1000 => Fma,
                0x5000 => Fms,
                0x9000 => Mul,
                0x20009000 => MulX,
                _ => bail!("unsupported FP/SIMD instruction {w:#010x}"),
            };
            let h = w >> 11 & 1;
            let (f, index) = match w >> 22 & 3 {
                0 => (H, h * 4 + (w >> 20 & 3)),
                2 => (S, h * 2 + (w >> 21 & 1)),
                3 if w & 0x200000 == 0 => (D, h),
                _ => bail!("reserved indexed multiply"),
            };
            let factor = f.lane(b, index);
            return Ok(map_lanes(f, lanes(w, f)?, |i| {
                self.eval(f, op, f.lane(a, i), factor, f.lane(dst, i))
            }));
        }

        // FADDP and pairwise min/max, either a scalar pair or a vector reduction.
        if matches!(
            w & 0x9f3ffc00,
            0x1e30d800 | 0x1e30c800 | 0x1e30f800 | 0x0e30c800 | 0x0e30f800
        ) {
            ensure!(scalar || !u || (q && !double), "invalid FP reduction");
            ensure!(!scalar || q, "invalid scalar pair");
            let f = if u { format } else { H };
            let op = match (w & 0xf000, high) {
                (0xd000, false) if scalar => Add,
                (0xf000, true) => Min,
                (0xf000, false) => Max,
                (0xc000, true) => MinNum,
                (0xc000, false) => MaxNum,
                _ => bail!("reserved FP reduction"),
            };
            let count = if scalar { 2 } else { lanes(w, f)? };
            return Ok(self.reduce(f, op, a, count));
        }

        self.vector_arithmetic(w, a, b, dst, format)
    }

    // FCADD and FCMLA operate on pairs of real and imaginary lanes.
    // Each FCMLA accumulates only one term of the complex product.
    fn complex(&mut self, w: u32, a: u128, b: u128, dst: u128, add: bool, indexed: bool) -> Result<u128> {
        let f = match w >> 22 & 3 {
            1 => H,
            2 => S,
            3 if !indexed => D,
            _ => bail!("reserved complex FP size"),
        };
        let count = lanes(w, f)?;
        let rotation = if add {
            1 + 2 * (w >> 12 & 1)
        } else if indexed {
            w >> 13 & 3
        } else {
            w >> 11 & 3
        };
        let index = if indexed {
            let high = w >> 11 & 1;
            let pair = if f == H {
                2 * high + (w >> 21 & 1)
            } else {
                ensure!(w & (1 << 30) != 0 && w & (1 << 21) == 0, "invalid FCMLA index");
                high
            };
            ensure!(2 * pair < count, "FCMLA element out of range");
            Some(2 * pair)
        } else {
            None
        };

        Ok(map_lanes(f, count, |i| {
            let pair = i & !1;
            let x = f.lane(a, if add { i } else { pair + (rotation & 1) });
            let y = f.lane(b, index.unwrap_or(pair) + ((i ^ rotation) & 1));
            let negate = matches!((rotation, i & 1), (1, 0) | (2, _) | (3, 1));
            let y = if negate { y ^ f.sign } else { y };
            if add {
                self.eval(f, Op::Add, x, y, 0)
            } else {
                self.eval(f, Op::Fma, x, y, f.lane(dst, i))
            }
        }))
    }

    fn reduce(&mut self, f: Format, op: Op, source: u128, count: u32) -> u128 {
        // Reduce adjacent pairs in order so NaN selection follows the guest.
        let mut work = [0; 8];
        for i in 0..count {
            work[i as usize] = f.lane(source, i);
        }

        let mut remaining = count as usize;
        while remaining > 1 {
            remaining /= 2;
            for i in 0..remaining {
                work[i] = self.eval(f, op, work[2 * i], work[2 * i + 1], 0);
            }
        }
        work[0].into()
    }

    fn vector_arithmetic(&mut self, w: u32, a: u128, b: u128, dst: u128, format: Format) -> Result<u128> {
        use Op::*;

        let scalar = w & (1 << 28) != 0;
        let u = w & (1 << 29) != 0;

        // Two-register miscellaneous. Half precision has a separate opcode bank.
        if w & 0x8f000000 == 0x0e000000 {
            let half = w >> 17 & 63 == 0x3c && w & 0x400 == 0;
            let f = if half { H } else { format };
            let misc = (w & 0xafbffc00) ^ if half { 0x00180000 } else { 0 };
            let conversion = misc & !0x20000000;
            let rounding = match conversion {
                0x0e21a800 => Some(Round::Even),
                0x0e21c800 => Some(Round::Away),
                0x0ea1a800 => Some(Round::Up),
                0x0e21b800 => Some(Round::Down),
                0x0ea1b800 => Some(Round::Zero),
                _ => None,
            };

            if let Some(mode) = rounding {
                return Ok(map_lanes(f, lanes(w, f)?, |i| {
                    self.float_to_integer(f, f.lane(a, i), f.bits, u, mode, 0)
                }));
            }

            if conversion == 0x0e21d800 {
                return Ok(map_lanes(f, lanes(w, f)?, |i| {
                    self.integer_to_float(f, int_value(f.lane(a, i), f.bits, u), 0)
                }));
            }

            if matches!(misc, 0x0ea1d800 | 0x2ea1d800) || (scalar && misc == 0x0ea1f800) {
                return Ok(map_lanes(f, lanes(w, f)?, |i| {
                    self.estimate(f, f.lane(a, i), u, misc == 0x0ea1f800)
                }));
            }

            let unary = match misc {
                0x0ea0d800 => Some(Eq),
                0x2ea0c800 => Some(Ge),
                0x0ea0c800 => Some(Gt),
                0x0ea0e800 => Some(Lt),
                0x2ea0d800 => Some(Le),
                0x2ea1f800 if !scalar => Some(Sqrt),
                0x0ea0f800 if !scalar => Some(Abs),
                0x2ea0f800 if !scalar => Some(Neg),
                0x0e218800 if !scalar => Some(Integral(Round::Even, false)),
                0x0ea18800 if !scalar => Some(Integral(Round::Up, false)),
                0x0e219800 if !scalar => Some(Integral(Round::Down, false)),
                0x0ea19800 if !scalar => Some(Integral(Round::Zero, false)),
                0x2e218800 if !scalar => Some(Integral(Round::Away, false)),
                0x2e219800 if !scalar => Some(Integral(self.rounding(), true)),
                0x2ea19800 if !scalar => Some(Integral(self.rounding(), false)),
                _ => None,
            };
            if let Some(op) = unary {
                return Ok(map_lanes(f, lanes(w, f)?, |i| {
                    self.eval(f, op, f.lane(a, i), 0, 0)
                }));
            }
        }

        // Three-register arithmetic and masks. Pairwise forms concatenate
        // adjacent pairs from Rn then Rm, even when Rd aliases a source.
        let half = w & 0x0060c000 == 0x00400000;
        let f = if half { H } else { format };
        let key = (w & 0xafa0fc00) ^ if half { 0x0020c000 } else { 0 };
        let op = match key {
            0x0e20d400 | 0x2e20d400 if !scalar => Add,
            0x0ea0d400 if !scalar => Sub,
            0x2ea0d400 => AbsDiff,
            0x2e20dc00 if !scalar => Mul,
            0x0e20dc00 => MulX,
            0x2e20fc00 if !scalar => Div,
            0x0e20cc00 if !scalar => Fma,
            0x0ea0cc00 if !scalar => Fms,
            0x0e20e400 => Eq,
            0x2e20e400 => Ge,
            0x2ea0e400 => Gt,
            0x2e20ec00 => AbsGe,
            0x2ea0ec00 => AbsGt,
            0x0e20f400 | 0x2e20f400 if !scalar => Max,
            0x0ea0f400 | 0x2ea0f400 if !scalar => Min,
            0x0e20c400 | 0x2e20c400 if !scalar => MaxNum,
            0x0ea0c400 | 0x2ea0c400 if !scalar => MinNum,
            0x0e20fc00 => RecipStep,
            0x0ea0fc00 => SqrtStep,
            _ => bail!("unsupported FP/SIMD instruction {w:#010x}"),
        };
        let count = lanes(w, f)?;
        let pairs = u && matches!(op, Add | Min | Max | MinNum | MaxNum);
        Ok(map_lanes(f, count, |i| {
            let (x, y) = if pairs {
                let src = if i < count / 2 { a } else { b };
                let index = 2 * i % count;
                (f.lane(src, index), f.lane(src, index + 1))
            } else {
                (f.lane(a, i), f.lane(b, i))
            };
            self.eval(f, op, x, y, f.lane(dst, i))
        }))
    }
}
