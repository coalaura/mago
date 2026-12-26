//! Baseline vector operations used by Linux context switches and static libc.
//! Keep the guest register file separate from host FP and SIMD state.
use super::Vp;
use anyhow::{Result, bail, ensure};
use std::ops::{Add, Div, Mul, Sub};

const CPACR_EL1: u32 = 0xc082;
const FPCR: u32 = 0xda20;

fn repeat(value: u128, bits: u32) -> u128 {
    let mask = (1u128 << bits) - 1;
    (value & mask) * (u128::MAX / mask)
}

// ARM's immediate encodes a sign, a biased three-bit exponent and four
// explicit fraction bits. These constants are exact in both formats.
fn fp_immediate(imm: u32) -> f64 {
    let sign = u64::from(imm >> 7) << 63;
    let exponent = u64::from(((imm >> 4) ^ 4) & 7) + 1020;
    f64::from_bits(sign | exponent << 52 | u64::from(imm & 15) << 48)
}

fn fp_arithmetic<T>(op: u32, left: T, right: T) -> T
where
    T: Mul<Output = T> + Div<Output = T> + Add<Output = T> + Sub<Output = T>,
{
    match op {
        0 => left * right,
        1 => left / right,
        2 => left + right,
        _ => left - right,
    }
}

// MOVI / MVNI. The .2d encoding expands each bit to a byte.
fn vector_immediate(word: u32) -> Result<u128> {
    let imm = u128::from((word >> 11 & 0xe0) | (word >> 5 & 31));
    let invert = word & (1 << 29) != 0;
    let mode = word >> 12 & 15;
    let expanded = match mode {
        0 | 2 | 4 | 6 => repeat(imm << (mode * 4), 32),
        8 | 10 => repeat(imm << ((mode - 8) * 4), 16),
        12 => repeat((imm << 8) | 255, 32),
        13 => repeat((imm << 16) | 65535, 32),
        14 if invert => {
            let mut bytes = 0;
            for bit in 0..8 {
                bytes |= (((imm >> bit) & 1) * 255) << (bit * 8);
            }
            return Ok(repeat(bytes, 64));
        }
        14 => repeat(imm, 8),
        _ => bail!("unsupported SIMD immediate"),
    };

    Ok(if invert { !expanded } else { expanded })
}

impl Vp {
    pub(super) fn fp_enabled(&self) -> bool {
        let fpen = self.regs.get(&CPACR_EL1).copied().unwrap_or(0) >> 20 & 3;
        fpen == 3 || (fpen == 1 && !self.user())
    }

    pub(super) fn simd(&mut self, w: u32) -> Result<()> {
        let rd = w & 31;
        let rn = w >> 5 & 31;
        let a = self.vectors[rn as usize];
        let b = self.vectors[(w >> 16 & 31) as usize];
        let q = w >> 30 & 1 != 0;
        let mask = if q { u128::MAX } else { u64::MAX as u128 };

        let bits = 8u32 << (w >> 22 & 3);
        let lanes = if q { 128 } else { 64 };
        let narrow = (1u128 << bits) - 1;
        let value = match w & 0xfffffc00 {
            // INS from a general-purpose register.
            _ if w & 0xffe0fc00 == 0x4e001c00 => {
                let imm = w >> 16 & 31;
                ensure!(imm & 15 != 0, "invalid INS lane");
                let bits = 8 << imm.trailing_zeros();
                let shift = (imm * 4) & !(bits - 1);
                let field = ((1u128 << bits) - 1) << shift;
                (self.vectors[rd as usize] & !field)
                    | ((u128::from(self.read(rn)) << shift) & field)
            }
            _ if w & 0xbfe08400 == 0x2e000000 => {
                // EXT
                let shift = (w >> 11 & 15) * 8;
                ensure!(shift < lanes, "invalid EXT lane");
                if shift == 0 {
                    a & mask
                } else {
                    ((a & mask) >> shift | b << (lanes - shift)) & mask
                }
            }
            _ if w & 0xbf3ffc00 == 0x0e212800 => {
                // XTN / XTN2
                ensure!(bits < 64, "invalid narrowing width");
                let low = (0..64 / bits)
                    .fold(0, |v, i| v | ((a >> (i * bits * 2)) & narrow) << (i * bits));
                if q {
                    low << 64 | self.vectors[rd as usize] & (u64::MAX as u128)
                } else {
                    low
                }
            }
            _ if w & 0xbf20fc00 == 0x2e204400 => {
                // USHL uses the signed low byte in each lane.
                let mut out = 0;
                for i in 0..lanes / bits {
                    let shift = (b >> (i * bits)) as i8;
                    let v = (a >> (i * bits)) & narrow;
                    if u32::from(shift.unsigned_abs()) < bits {
                        let part = if shift < 0 {
                            v >> shift.unsigned_abs()
                        } else {
                            v << shift
                        };
                        out |= (part & narrow) << (i * bits);
                    }
                }
                out
            }
            _ if w & 0x00780000 != 0 && matches!(w & 0xbf80fc00, 0x2f000400 | 0x0f005400) => {
                // USHR / SHL
                let imm = w >> 16 & 127;
                ensure!(imm >= 8, "invalid shift width");
                let bits = 1 << imm.ilog2();
                let field = (1u128 << bits) - 1;
                let mut out = 0;
                for i in 0..lanes / bits {
                    let part = (a >> (i * bits)) & field;
                    let shifted = if w & (1 << 29) != 0 {
                        part >> (2 * bits - imm)
                    } else {
                        part << (imm - bits)
                    };
                    out |= (shifted & field) << (i * bits);
                }
                out
            }
            _ if w & 0xbffffc00 == 0x0e200800 => a.swap_bytes().rotate_left(64) & mask, // REV64 .8b/.16b
            _ if w & 0xbfe0fc00 == 0x0e601c00 => (a & !b) & mask,
            _ if w & 0xbffffc00 == 0x2e205800 => !a & mask,
            _ if w & 0xbfe09c00 == 0x0e000000 => {
                // TBL
                let count = 1 + (w >> 13 & 3);
                let mut out = 0u128;
                for i in 0..lanes / 8 {
                    let j = (b >> (8 * i)) as u8 as u32;
                    if j < 16 * count {
                        let reg = self.vectors[((rn + j / 16) & 31) as usize];
                        out |= ((reg >> (8 * (j % 16))) & 255) << (8 * i);
                    }
                }
                out
            }
            _ if w & 0xbfe0fc00 == 0x0e000400 => {
                // DUP element
                let imm = w >> 16 & 31;
                ensure!(imm & 15 != 0, "invalid element");
                let bits = 8 << imm.trailing_zeros();
                repeat(a >> ((imm * 4) & !(bits - 1)), bits) & mask
            }
            0x9e670000 => u128::from(self.read(rn)), // FMOV Dd, Xn
            0x1e270000 => u128::from(self.read(rn) as u32),
            0x9e660000 | 0x1e260000 => {
                let value = if w >> 31 != 0 {
                    a as u64
                } else {
                    a as u32 as u64
                };
                self.write(rd, value);
                return Ok(());
            }
            _ if w & 0xffa01fe0 == 0x1e201000 => {
                let immediate = fp_immediate(w >> 13 & 255);
                if w & (1 << 22) != 0 {
                    immediate.to_bits().into()
                } else {
                    (immediate as f32).to_bits().into()
                }
            }
            // Scalar arithmetic currently models the default FP environment.
            // Reject other modes instead of silently changing rounding.
            _ if w & 0xffa0cc00 == 0x1e200800 => {
                let fpcr = self.regs.get(&FPCR).copied().unwrap_or(0);
                ensure!(fpcr == 0, "unsupported FPCR mode");

                let op = w >> 12 & 3;
                if w & (1 << 22) != 0 {
                    let result =
                        fp_arithmetic(op, f64::from_bits(a as u64), f64::from_bits(b as u64));
                    result.to_bits().into()
                } else {
                    let result =
                        fp_arithmetic(op, f32::from_bits(a as u32), f32::from_bits(b as u32));
                    result.to_bits().into()
                }
            }
            0x1e22c000 => f64::from(f32::from_bits(a as u32)).to_bits().into(),
            0x1e604000 => a & u64::MAX as u128,
            0x1e204000 => a & u32::MAX as u128,
            _ if w & 0x9ff80c00 == 0x0f000400 => vector_immediate(w)? & mask,
            _ if w & 0xbfe0fc00 == 0x0ea01c00 => (a | b) & mask,
            _ if w & 0xbfe0fc00 == 0x2e201c00 => (a ^ b) & mask,
            _ if w & 0xbfe0fc00 == 0x0e201c00 => (a & b) & mask,
            _ if w & 0xbfe0fc00 == 0x0e000c00 => {
                let imm = w >> 16 & 31;
                ensure!(matches!(imm, 1 | 2 | 4 | 8), "invalid DUP width");
                repeat(self.read(rn).into(), 8 * imm) & mask
            }
            _ if w & 0xbfe0fc00 == 0x0e003c00 => {
                let imm = w >> 16 & 31;
                ensure!(imm & 15 != 0, "invalid UMOV width");
                let bits = 8 << imm.trailing_zeros();
                ensure!(q == (bits == 64), "invalid UMOV destination");
                let shift = ((imm >> 1) * 8) & !(bits - 1);
                let lane = (a >> shift) & ((1u128 << bits) - 1);
                self.write(rd, lane as u64);
                return Ok(());
            }
            _ if w & 0x9f20fc00 == 0x0e208400 => {
                let bits = 8 << (w >> 22 & 3);
                ensure!(q || bits < 64, "invalid SIMD lane size");

                // Reserve the high bit of each lane for carry propagation.
                let low = repeat((1u128 << (bits - 1)) - 1, bits);
                let add = |x: u128, y: u128| ((x & low) + (y & low)) ^ ((x ^ y) & !low);
                if w & (1 << 29) != 0 {
                    add(add(a, !b), repeat(1, bits)) & mask
                } else {
                    add(a, b) & mask
                }
            }
            0x0e205800 | 0x4e205800 => {
                u128::from_le_bytes(a.to_le_bytes().map(|b| b.count_ones() as u8)) & mask
            }
            0x2e303800 | 0x6e303800 => (a & mask).to_le_bytes().into_iter().map(u128::from).sum(),
            _ => bail!("unsupported FP/SIMD instruction {w:#010x}"),
        };

        self.vectors[rd as usize] = value;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::BASE;

    #[test]
    fn fp_access_follows_cpacr() {
        let mut vp = Vp::for_test(BASE, 4);
        assert!(!vp.fp_enabled());
        vp.regs.insert(CPACR_EL1, 1 << 20);
        assert!(vp.fp_enabled());
        vp.state(0);
        assert!(!vp.fp_enabled());
        vp.regs.insert(CPACR_EL1, 3 << 20);
        assert!(vp.fp_enabled());
    }

    #[test]
    fn vector_lanes_and_zero_extension() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.frame.x[9] = u64::MAX;
        vp.simd(0x4e080d20).unwrap(); // dup v0.2d,x9
        assert_eq!(vp.vectors[0], u128::MAX);
        vp.simd(0x4ee08400).unwrap(); // add v0.2d,v0.2d,v0.2d
        assert_eq!(vp.vectors[0], repeat((u64::MAX - 1).into(), 64));
        vp.simd(0x4e183c00).unwrap(); // umov x0,v0.d[1]
        assert_eq!(vp.frame.x[0], u64::MAX - 1);
        vp.simd(0x0e205800).unwrap(); // cnt v0.8b,v0.8b
        assert_eq!(vp.vectors[0], 0x0808080808080807);
        vp.simd(0x2e303800).unwrap(); // uaddlv h0,v0.8b
        assert_eq!(vp.vectors[0], 63);
        assert!(vp.simd(0x4e000c00).is_err());
    }

    #[test]
    fn immediate_and_shift_encodings_are_distinct() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.simd(0x2f000420).unwrap(); // mvni v0.2s,#1
        assert_eq!(vp.vectors[0], 0xfffffffefffffffe);
        vp.simd(0x2f3f0401).unwrap(); // ushr v1.2s,v0.2s,#1
        assert_eq!(vp.vectors[1], 0x7fffffff7fffffff);
        vp.simd(0x0f215422).unwrap(); // shl v2.2s,v1.2s,#1
        assert_eq!(vp.vectors[2], vp.vectors[0]);
    }

    #[test]
    fn scalar_floating_point() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.simd(0x1e6f1000).unwrap(); // fmov d0,#1.5
        vp.simd(0x1e201001).unwrap(); // fmov s1,#2
        vp.simd(0x1e22c021).unwrap(); // fcvt d1,s1
        vp.simd(0x1e610802).unwrap(); // fmul d2,d0,d1
        assert_eq!(vp.vectors[2], u128::from(3.0f64.to_bits()));
        vp.regs.insert(FPCR, 1 << 22);
        assert!(vp.simd(0x1e610802).is_err());
    }
}
