//! Vector operations used by Linux, static libc and the VMApple restore kernel.
//! Keep the guest register file separate from host FP and SIMD state.
use super::Vp;
use anyhow::{Result, bail, ensure};

mod float;
mod fp;
mod integer;

pub(super) const CPACR_EL1: u32 = 0xc082;
const FPCR: u32 = 0xda20;
const FPSR: u32 = 0xda21;
const FPCR_FZ16: u64 = 1 << 19;
const FPCR_FZ: u64 = 1 << 24;
const FPCR_DN: u64 = 1 << 25;
const FPCR_AHP: u64 = 1 << 26;
const FPSR_IOC: u64 = 1;
const FPSR_DZC: u64 = 1 << 1;
const FPSR_OFC: u64 = 1 << 2;
const FPSR_UFC: u64 = 1 << 3;
const FPSR_IXC: u64 = 1 << 4;
const FPSR_IDC: u64 = 1 << 7;
const FPSR_QC: u64 = 1 << 27;

// AESE/AESD apply the round key before substitution. AES-NI applies it
// last, so use a zero key there. AESMC only needs the mixing operation.
fn aes_round(op: u32, dst: u128, src: u128) -> Result<u128> {
    use std::arch::x86_64::*;
    ensure!(
        is_x86_feature_detected!("aes"),
        "guest AES instruction requires host AES-NI"
    );
    // SAFETY: AES-NI checked above. A vector and a u128 have identical size,
    // and both accept all bit patterns.
    unsafe {
        let input = std::mem::transmute::<u128, __m128i>(if op < 2 { dst ^ src } else { src });
        let zero = _mm_setzero_si128();
        let value = match op {
            0 => _mm_aesenclast_si128(input, zero),
            1 => _mm_aesdeclast_si128(input, zero),
            2 => _mm_aesenc_si128(_mm_aesdeclast_si128(input, zero), zero),
            _ => _mm_aesimc_si128(input),
        };
        Ok(std::mem::transmute::<__m128i, u128>(value))
    }
}

fn words(v: u128) -> [u32; 4] {
    std::array::from_fn(|i| (v >> (i * 32)) as u32)
}

fn pack(v: [u32; 4]) -> u128 {
    v.into_iter().rev().fold(0, |x, y| x << 32 | u128::from(y))
}

// SHA1C, SHA1P and SHA1M update four state words per instruction.
fn sha1_rounds(op: u32, state: u128, mut e: u32, schedule: u128) -> u128 {
    let [mut a, mut b, mut c, mut d] = words(state);
    for word in words(schedule) {
        let f = match op {
            0 => (b & c) ^ (!b & d),
            1 => b ^ c ^ d,
            _ => (b & c) ^ (b & d) ^ (c & d),
        };
        let next = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(word);
        (a, b, c, d, e) = (next, a, b.rotate_right(2), c, d);
    }
    pack([a, b, c, d])
}

// SHA256H and SHA256H2 take the state halves in opposite orders.
fn sha256_rounds(second: bool, dst: u128, src: u128, schedule: u128) -> u128 {
    let (low, high) = if second { (src, dst) } else { (dst, src) };
    let [mut a, mut b, mut c, mut d] = words(low);
    let [mut e, mut f, mut g, mut h] = words(high);
    for word in words(schedule) {
        let sum1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let sum0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let choice = (e & f) ^ (!e & g);
        let majority = (a & b) ^ (a & c) ^ (b & c);
        let temp1 = h.wrapping_add(word).wrapping_add(choice).wrapping_add(sum1);
        let next = temp1.wrapping_add(majority).wrapping_add(sum0);
        (a, b, c, d, e, f, g, h) = (next, a, b, c, d.wrapping_add(temp1), e, f, g);
    }
    if second {
        pack([e, f, g, h])
    } else {
        pack([a, b, c, d])
    }
}

// The two rounds in SHA512H and SHA512H2 run high lane first. The low
// lane depends on that result, even when the operand registers overlap.
fn sha512_rounds(second: bool, dst: u128, src_n: u128, src_m: u128) -> u128 {
    let (dst_low, dst_high) = (dst as u64, (dst >> 64) as u64);
    let (m_low, m_high) = (src_m as u64, (src_m >> 64) as u64);
    let n_low = src_n as u64;
    let (low, high) = if second {
        let round = |a: u64, b: u64, c: u64, w: u64| {
            let majority = (a & b) ^ (a & c) ^ (b & c);
            let sum = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            w.wrapping_add(majority).wrapping_add(sum)
        };
        let high = round(m_low, m_high, n_low, dst_high);
        (round(high, m_low, m_high, dst_low), high)
    } else {
        let round = |e: u64, f: u64, g: u64, w: u64| {
            let choice = (e & f) ^ (!e & g);
            let sum = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            w.wrapping_add(choice).wrapping_add(sum)
        };
        let n_high = (src_n >> 64) as u64;
        let high = round(m_high, n_low, n_high, dst_high);
        (round(high.wrapping_add(m_low), m_high, n_low, dst_low), high)
    };
    (u128::from(high) << 64) | u128::from(low)
}

fn repeat(value: u128, bits: u32) -> u128 {
    let mask = (1u128 << bits) - 1;
    (value & mask) * (u128::MAX / mask)
}

// Narrowing instructions with the "2" suffix preserve the low half of Rd.
fn write_half(dst: u128, value: u128, high: bool) -> u128 {
    if high {
        (value << 64) | (dst & u128::from(u64::MAX))
    } else {
        value
    }
}

fn rotate_lanes_right(value: u128, amount: u32) -> u128 {
    let low = (value as u64).rotate_right(amount);
    let high = ((value >> 64) as u64).rotate_right(amount);
    u128::from(low) | (u128::from(high) << 64)
}

// Flipping the sign bit puts signed lanes in unsigned comparison order.
fn lane_extreme(left: u128, right: u128, sign: u128, minimum: bool) -> u128 {
    let left = left ^ sign;
    let right = right ^ sign;
    let result = if minimum {
        left.min(right)
    } else {
        left.max(right)
    };
    result ^ sign
}

// ARM's immediate encodes a sign, a biased three-bit exponent and four
// explicit fraction bits. These constants are exact in both formats.
fn fp_immediate(imm: u32) -> f64 {
    let sign = u64::from(imm >> 7) << 63;
    let exponent = u64::from(((imm >> 4) ^ 4) & 7) + 1020;
    f64::from_bits(sign | exponent << 52 | u64::from(imm & 15) << 48)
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
        15 if !invert => {
            return Ok(repeat(
                u128::from((fp_immediate(imm as u32) as f32).to_bits()),
                32,
            ));
        }
        15 if word & (1 << 30) != 0 => {
            return Ok(repeat(u128::from(fp_immediate(imm as u32).to_bits()), 64));
        }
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
        ensure!(
            !matches!(w >> 24, 0x3e | 0x3f),
            "reserved FP/SIMD encoding {w:#010x}"
        );
        let rd = w & 31;
        let rn = w >> 5 & 31;
        let a = self.frame.vectors[rn as usize];
        let b = self.frame.vectors[(w >> 16 & 31) as usize];
        let q = w >> 30 & 1 != 0;

        // Scalar D compares and add/sub use the vector opcodes with one lane.
        let scalar_d = w & 0xdfc00000 == 0x5ec00000;
        let lane_op = if scalar_d { w & !(1 << 28) } else { w };
        let lanes = if q && !scalar_d { 128 } else { 64 };
        let mask = u128::MAX >> (128 - lanes);
        let bits = 8u32 << (w >> 22 & 3);
        let narrow = (1u128 << bits) - 1;
        let sign = if w & (1 << 29) == 0 {
            1u128 << (bits - 1)
        } else {
            0
        };

        let value = match w & 0xfffffc00 {
            _ if w & 0x9f3efc00 == 0x0e30a800 => {
                // SMINV / SMAXV / UMINV / UMAXV
                ensure!(bits < 64 && (q || bits < 32), "invalid reduction width");
                let min = w & (1 << 16) != 0;
                let mut out = a & narrow;
                for i in 1..lanes / bits {
                    let lane = (a >> (i * bits)) & narrow;
                    out = lane_extreme(out, lane, sign, min);
                }
                out
            }
            _ if matches!(
                lane_op & 0xbf20fc00,
                0x0e203400 | 0x0e203c00 | 0x2e203400 | 0x2e203c00 | 0x2e208c00 | 0x0e208c00
            ) =>
            {
                // CMGT / CMGE / CMHI / CMHS / CMEQ / CMTST
                ensure!(q || bits < 64, "invalid compare width");
                let mut out = 0;
                for i in 0..lanes / bits {
                    let x = (a >> (i * bits)) & narrow;
                    let y = (b >> (i * bits)) & narrow;
                    let matches = match w >> 10 & 63 {
                        13 => (x ^ sign) > (y ^ sign),
                        15 => (x ^ sign) >= (y ^ sign),
                        _ if w & (1 << 29) == 0 => x & y != 0,
                        _ => x == y,
                    };
                    if matches {
                        out |= narrow << (i * bits);
                    }
                }
                out
            }
            _ if matches!(
                lane_op & 0xbf3ffc00,
                0x0e209800 | 0x0e20a800 | 0x0e208800 | 0x2e208800 | 0x2e209800
            ) =>
            {
                // CMEQ, CMLT, CMGT, CMGE, CMLE against zero.
                ensure!(q || bits < 64, "invalid compare width");
                let mut out = 0;
                for i in 0..lanes / bits {
                    let x = (a >> (i * bits)) & narrow;
                    let negative = x & (1 << (bits - 1)) != 0;
                    let matches = match lane_op & 0xbf3ffc00 {
                        0x0e209800 => x == 0,
                        0x0e20a800 => negative,
                        0x0e208800 => !negative && x != 0,
                        0x2e208800 => !negative,
                        _ => negative || x == 0,
                    };
                    if matches {
                        out |= narrow << (i * bits);
                    }
                }
                out
            }
            _ if w & 0x9f80fc00 == 0x0f00a400 && w & 0x00780000 != 0 => {
                // SSHLL / USHLL, low or high half
                let imm = (w >> 16) & 127;
                ensure!((8..64).contains(&imm), "invalid widening shift");
                let width = 1 << imm.ilog2();
                let x = if q { a >> 64 } else { a };
                let field = (1u128 << width) - 1;
                let wide = (1u128 << (2 * width)) - 1;
                let mut out = 0;
                for i in 0..64 / width {
                    let mut lane = (x >> (i * width)) & field;
                    if w & (1 << 29) == 0 && lane >> (width - 1) != 0 {
                        lane |= field << width;
                    }
                    out |= ((lane << (imm - width)) & wide) << (i * width * 2);
                }
                out
            }
            _ if w & 0xbf3ffc00 == 0x0e31b800 => {
                // ADDV
                ensure!(bits < 64 && (q || bits < 32), "invalid reduction width");
                let mut sum = 0;
                for i in 0..lanes / bits {
                    sum += (a >> (i * bits)) & narrow;
                }
                sum & narrow
            }
            _ if matches!(w & 0xbf20bc00, 0x0e001800 | 0x0e002800 | 0x0e003800) => {
                ensure!(q || bits < 64, "invalid shuffle width");
                let half = lanes / bits / 2;
                let shuffle = w >> 12 & 3;
                let part = w >> 14 & 1;
                let mut out = 0;

                for lane in 0..half {
                    let pair = 2 * lane;
                    let (src, dst_a, dst_b) = match shuffle {
                        1 => (pair + part, lane, lane + half),     // UZP1/2
                        2 => (pair + part, pair, pair + 1),        // TRN1/2
                        _ => (lane + part * half, pair, pair + 1), // ZIP1/2
                    };
                    let shift = src * bits;
                    out |= ((a >> shift) & narrow) << (dst_a * bits);
                    out |= ((b >> shift) & narrow) << (dst_b * bits);
                }
                out
            }
            _ if w & 0xbfe0fc00 == 0x2e601c00 => {
                let select = self.frame.vectors[rd as usize];
                ((a & select) | (b & !select)) & mask
            }
            _ if w & 0x9ff81c00 == 0x0f001400 && w >> 12 & 15 < 12 => {
                // ORR / BIC immediate
                let imm = vector_immediate(w & !(1 << 12))?;
                let dst = self.frame.vectors[rd as usize];
                if w & (1 << 29) != 0 {
                    (dst & imm) & mask
                } else {
                    (dst | imm) & mask
                }
            }
            _ if w & 0xffe08400 == 0x6e000400 => {
                // INS (element)
                let imm = w >> 16 & 31;
                ensure!(imm & 15 != 0, "invalid INS lane");
                let bits = 8 << imm.trailing_zeros();
                let dst = (imm * 4) & !(bits - 1);
                let src = ((w >> 11 & 15) * 8) & !(bits - 1);
                let field = ((1u128 << bits) - 1) << dst;
                (self.frame.vectors[rd as usize] & !field) | (((a >> src) << dst) & field)
            }
            _ if w & 0xbfbffc00 == 0x2ea0f800 => {
                // FNEG
                ensure!(q || bits == 32, "invalid FNEG width");
                (a ^ repeat(1u128 << (bits - 1), bits)) & mask
            }
            _ if w & 0xbfa0fc00 == 0x2ea01c00 => {
                // BIT / BIF
                let select = if w & (1 << 22) == 0 { b } else { !b };
                ((a & select) | (self.frame.vectors[rd as usize] & !select)) & mask
            }
            0x5ef1b800 => u128::from((a as u64).wrapping_add((a >> 64) as u64)), // ADDP
            _ if w & 0xbffffc00 == 0x2e200800 => {
                let mut bytes = a.to_le_bytes();
                for chunk in bytes.chunks_exact_mut(4) {
                    chunk.reverse();
                }
                u128::from_le_bytes(bytes) & mask
            }
            0x5e280800 => u128::from((a as u32).rotate_right(2)), // SHA1H
            0x5e281800 => {
                // SHA1SU1
                let t = self.frame.vectors[rd as usize] ^ (a >> 32);
                let mut words = words(t).map(|x| x.rotate_left(1));
                words[3] ^= words[0].rotate_left(1);
                pack(words)
            }
            _ if w & 0xffe0fc00 == 0x5e003000 => {
                // SHA1SU0
                let dst = self.frame.vectors[rd as usize];
                dst ^ b ^ ((dst >> 64) | (a << 64))
            }
            _ if matches!(w & 0xffe0fc00, 0x5e000000 | 0x5e001000 | 0x5e002000) => {
                sha1_rounds(w >> 12 & 3, self.frame.vectors[rd as usize], a as u32, b)
            }
            0x5e282800 => {
                // SHA256SU0
                let mut dst = words(self.frame.vectors[rd as usize]);
                let next = words((self.frame.vectors[rd as usize] >> 32) | (a << 96));
                for (d, x) in dst.iter_mut().zip(next) {
                    *d = d.wrapping_add(x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3));
                }
                pack(dst)
            }
            _ if w & 0xffe0fc00 == 0x5e006000 => {
                // SHA256SU1
                let mut dst = words(self.frame.vectors[rd as usize]);
                let next = words((a >> 32) | (b << 96));
                let prev = words(b);
                for i in 0..4 {
                    let x = if i < 2 { prev[i + 2] } else { dst[i - 2] };
                    dst[i] = dst[i]
                        .wrapping_add(next[i])
                        .wrapping_add(x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10));
                }
                pack(dst)
            }
            _ if w & 0xffe0ec00 == 0x5e004000 => {
                sha256_rounds(w & (1 << 12) != 0, self.frame.vectors[rd as usize], a, b)
            }
            _ if w & 0xffffcc00 == 0x4e284800 => {
                aes_round(w >> 12 & 3, self.frame.vectors[rd as usize], a)?
            }
            _ if w & 0xffe0fc00 == 0x5e000400 => {
                // DUP scalar (MOV from a vector element)
                let imm = w >> 16 & 31;
                ensure!(imm & 15 != 0, "invalid scalar lane");
                let bits = 8 << imm.trailing_zeros();
                (a >> ((imm * 4) & !(bits - 1))) & ((1u128 << bits) - 1)
            }
            _ if w & 0xbfe0fc00 == 0x0ee0e000 => {
                // PMULL/PMULL2, carryless multiplication of two 64-bit lanes.
                let shift = if q { 64 } else { 0 };
                let x = (a >> shift) & narrow;
                let y = (b >> shift) & narrow;
                let mut out = 0;
                for i in 0..64 {
                    out ^= (x << i) & 0u128.wrapping_sub(y >> i & 1);
                }
                out
            }
            _ if matches!(w & 0xbf20fc00, 0x0e209c00 | 0x0e209400 | 0x2e209400) => {
                // MUL / MLA / MLS. Only the low half of each product survives.
                ensure!(bits < 64, "invalid multiply width");
                let mut out = 0;
                for i in (0..lanes).step_by(bits as usize) {
                    let product = ((a >> i) & narrow) * ((b >> i) & narrow);
                    let dst = (self.frame.vectors[rd as usize] >> i) & narrow;
                    let result = if w & (1 << 11) != 0 {
                        product
                    } else if w & (1 << 29) != 0 {
                        dst.wrapping_sub(product)
                    } else {
                        dst + product
                    };
                    out |= (result & narrow) << i;
                }
                out
            }
            0x1e614000 => (a ^ (1u128 << 63)) & u64::MAX as u128,
            0x1e214000 => (a ^ (1u128 << 31)) & u32::MAX as u128,
            0x1e60c000 => a & i64::MAX as u128,
            0x1e20c000 => a & i32::MAX as u128,
            _ if matches!(w & 0xffe08000, 0xce000000 | 0xce200000) => {
                // EOR3 / BCAX
                let c = self.frame.vectors[(w >> 10 & 31) as usize];
                if w & (1 << 21) == 0 {
                    a ^ b ^ c
                } else {
                    a ^ (b & !c)
                }
            }
            _ if w & 0xffe0f800 == 0xce608000 => {
                // SHA512H, SHA512H2
                sha512_rounds(w & 0x400 != 0, self.frame.vectors[rd as usize], a, b)
            }
            0xcec08000 => {
                // SHA512SU0
                let dst = self.frame.vectors[rd as usize];
                let sigma = |x: u64| x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7);
                let dst_high = (dst >> 64) as u64;
                let low = (dst as u64).wrapping_add(sigma(dst_high));
                let high = dst_high.wrapping_add(sigma(a as u64));
                (u128::from(high) << 64) | u128::from(low)
            }
            _ if w & 0xffe0fc00 == 0xce608800 => {
                // SHA512SU1
                let dst = self.frame.vectors[rd as usize];
                let lane = |shift: u32| {
                    let x = (a >> shift) as u64;
                    let sigma = x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6);
                    ((dst >> shift) as u64)
                        .wrapping_add(sigma)
                        .wrapping_add((b >> shift) as u64)
                };
                (u128::from(lane(64)) << 64) | u128::from(lane(0))
            }
            _ if w & 0xffe0fc00 == 0xce608c00 => a ^ rotate_lanes_right(b, 63), // RAX1
            _ if w & 0xffe00000 == 0xce800000 => rotate_lanes_right(a ^ b, w >> 10 & 63), // XAR
            _ if w & 0x9f20f400 == 0x0e206400 => {
                // SMAX, SMIN, UMAX, UMIN
                ensure!(bits < 64, "invalid min/max width");
                let min = w & 0x800 != 0;
                let mut out = 0;
                for i in (0..lanes).step_by(bits as usize) {
                    let x = (a >> i) & narrow;
                    let y = (b >> i) & narrow;
                    out |= lane_extreme(x, y, sign, min) << i;
                }
                out
            }
            _ if w & 0xbf20fc00 == 0x0e20bc00 || w & 0x9f20f400 == 0x0e20a400 => {
                // ADDP, SMAXP, SMINP, UMAXP, UMINP
                let add = w & (1 << 12) != 0;
                ensure!(bits < 64 || (add && q), "invalid pairwise width");
                let min = w & 0x800 != 0;
                let mut out = 0;
                for (offset, src) in [(0, a), (lanes / 2, b)] {
                    for i in (0..lanes / 2).step_by(bits as usize) {
                        let x = (src >> (2 * i)) & narrow;
                        let y = (src >> (2 * i + bits)) & narrow;
                        let result = if add {
                            (x + y) & narrow
                        } else {
                            lane_extreme(x, y, sign, min)
                        };
                        out |= result << (offset + i);
                    }
                }
                out
            }
            // INS from a general-purpose register.
            _ if w & 0xffe0fc00 == 0x4e001c00 => {
                let imm = w >> 16 & 31;
                ensure!(imm & 15 != 0, "invalid INS lane");
                let bits = 8 << imm.trailing_zeros();
                let shift = (imm * 4) & !(bits - 1);
                let field = ((1u128 << bits) - 1) << shift;
                (self.frame.vectors[rd as usize] & !field)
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
                    low << 64 | self.frame.vectors[rd as usize] & (u64::MAX as u128)
                } else {
                    low
                }
            }
            _ if w & 0xbf3ffc00 == 0x0e200800 => {
                // REV64 reverses elements within each 64-bit half.
                ensure!(bits < 64, "invalid REV64 width");
                let mut out = 0;
                for i in (0..lanes).step_by(bits as usize) {
                    out |= ((a >> i) & narrow) << (i ^ (64 - bits));
                }
                out
            }
            _ if w & 0xbfe0fc00 == 0x0ee01c00 => (a | !b) & mask, // ORN
            _ if w & 0xbfe0fc00 == 0x0e601c00 => (a & !b) & mask,
            _ if w & 0xbffffc00 == 0x2e205800 => !a & mask,
            _ if w & 0xbfe08c00 == 0x0e000000 => {
                // TBL zeroes out-of-range bytes; TBX keeps the destination byte.
                let count = 1 + (w >> 13 & 3);
                let fallback = if w & 0x1000 != 0 {
                    self.frame.vectors[rd as usize]
                } else {
                    0
                };
                let mut out = 0u128;
                for i in 0..lanes / 8 {
                    let index = (b >> (8 * i)) as u32 & 255;
                    let byte = if index < 16 * count {
                        let reg = self.frame.vectors[((rn + index / 16) & 31) as usize];
                        reg >> (8 * (index % 16))
                    } else {
                        fallback >> (8 * i)
                    };
                    out |= (byte & 255) << (8 * i);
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
            0x9eae0000 => {
                // FMOV Xd, Vn.D[1]
                self.write(rd, (a >> 64) as u64);
                return Ok(());
            }
            0x9eaf0000 => write_half(self.frame.vectors[rd as usize], self.read(rn).into(), true),
            0x9ee60000 | 0x1ee60000 => {
                self.write(rd, u64::from(a as u16));
                return Ok(());
            }
            0x9ee70000 | 0x1ee70000 => u128::from(self.read(rn) as u16),
            _ if w & 0x9ff80c00 == 0x0f000400 => vector_immediate(w)? & mask,
            _ if w & 0xbfe0fc00 == 0x0ea01c00 => (a | b) & mask,
            _ if w & 0xbfe0fc00 == 0x2e201c00 => (a ^ b) & mask,
            _ if w & 0xbfe0fc00 == 0x0e201c00 => (a & b) & mask,
            _ if w & 0xbfe0fc00 == 0x0e000c00 => {
                let imm = w >> 16 & 31;
                ensure!(matches!(imm, 1 | 2 | 4 | 8), "invalid DUP width");
                repeat(self.read(rn).into(), 8 * imm) & mask
            }
            _ if matches!(w & 0xbfe0fc00, 0x0e003c00 | 0x0e002c00) => {
                let signed = w & (1 << 12) == 0;
                let imm = w >> 16 & 31;
                ensure!(imm & 15 != 0, "invalid MOV lane");
                let bits = 8 << imm.trailing_zeros();
                let width = if q { 64 } else { 32 };
                let valid = if signed {
                    bits < width
                } else {
                    q == (bits == 64)
                };
                ensure!(valid, "invalid MOV destination");
                let shift = ((imm >> 1) * 8) & !(bits - 1);
                let lane = (a >> shift) & ((1u128 << bits) - 1);
                let value = if signed {
                    let extended = (lane << (128 - bits)) as i128 >> (128 - bits);
                    (extended as u128) & ((1u128 << width) - 1)
                } else {
                    lane
                };
                self.write(rd, value as u64);
                return Ok(());
            }
            _ if lane_op & 0x9f20fc00 == 0x0e208400 => {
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
            _ if matches!(w >> 24, 0x1e | 0x1f | 0x9e) => return self.scalar_fp(w, a, b),
            _ => match self.integer(w, a, b)? {
                Some(value) => value,
                None => self.vector_fp(w, a, b)?,
            },
        };

        self.frame.vectors[rd as usize] = value;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::BASE;

    #[test]
    fn sha512_first_two_rounds() {
        // SHA-512("abc"), with K + W already added to the G/H pair.
        let mut vp = Vp::for_test(BASE, 0);
        vp.frame.vectors[27] = 0xffcd6031eaa6cf9b_90bb1e3d1f312338;
        vp.frame.vectors[29] = 0x1f83d9abfb41bd6b_9b05688c2b3e6c1f;
        vp.frame.vectors[28] = 0x510e527fade682d1_a54ff53a5f1d36f1;
        vp.simd(0xce7c83bb).unwrap(); // sha512h q27, q29, v28.2d
        assert_eq!(vp.frame.vectors[27], 0xb37b0cfa1b97e8a0_8765f88a49d017cf);

        vp.frame.vectors[25] = 0xa54ff53a5f1d36f1_3c6ef372fe94f82b;
        vp.frame.vectors[24] = 0xbb67ae8584caa73b_6a09e667f3bcc908;
        vp.simd(0xce78873b).unwrap(); // sha512h2 q27, q25, v24.2d
        assert_eq!(vp.frame.vectors[27], 0xf6afceb8bcfcddf5_1320f8c9fb872cc0);
    }

    #[test]
    fn sha512_schedule_reads_both_lanes_before_writeback() {
        let mut vp = Vp::for_test(BASE, 0);
        let input = 0x0123456789abcdef_fedcba9876543210;
        vp.frame.vectors[0] = input;
        vp.simd(0xcec08000).unwrap(); // sha512su0 v0.2d, v0.2d
        assert_eq!(vp.frame.vectors[0], 0x6f907deb1d5cb34d_6e6f8214e2a34cb1);
        vp.frame.vectors[0] = input;
        vp.simd(0xce608800).unwrap(); // sha512su1 v0.2d, v0.2d, v0.2d
        assert_eq!(vp.frame.vectors[0], 0x72e9d0dccf2bcd58_71162f2330d432a5);
    }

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
        assert_eq!(vp.frame.vectors[0], u128::MAX);
        vp.simd(0x4ee08400).unwrap(); // add v0.2d,v0.2d,v0.2d
        assert_eq!(vp.frame.vectors[0], repeat((u64::MAX - 1).into(), 64));
        vp.simd(0x4e183c00).unwrap(); // umov x0,v0.d[1]
        assert_eq!(vp.frame.x[0], u64::MAX - 1);
        vp.simd(0x0e205800).unwrap(); // cnt v0.8b,v0.8b
        assert_eq!(vp.frame.vectors[0], 0x0808080808080807);
        vp.simd(0x2e303800).unwrap(); // uaddlv h0,v0.8b
        assert_eq!(vp.frame.vectors[0], 63);
        assert!(vp.simd(0x4e000c00).is_err());
    }

    #[test]
    fn transpose_with_overlapping_registers() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.frame.vectors[0] = pack([1, 2, 3, 4]);
        vp.frame.vectors[1] = pack([5, 6, 7, 8]);

        vp.simd(0x4e816800).unwrap(); // trn2 v0.4s,v0.4s,v1.4s
        assert_eq!(words(vp.frame.vectors[0]), [2, 6, 4, 8]);

        vp.simd(0x0e812801).unwrap(); // trn1 v1.2s,v0.2s,v1.2s
        assert_eq!(words(vp.frame.vectors[1]), [2, 5, 0, 0]);

        let before = vp.frame.vectors;
        for opcode in [0x0ec12800, 0x0ec16800] {
            assert!(vp.simd(opcode).is_err(), "reserved 1D opcode {opcode:#x}");
            assert_eq!(vp.frame.vectors, before, "opcode {opcode:#x}");
        }
    }

    #[test]
    fn immediate_and_shift_encodings_are_distinct() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.simd(0x2f000420).unwrap(); // mvni v0.2s,#1
        assert_eq!(vp.frame.vectors[0], 0xfffffffefffffffe);
        vp.simd(0x2f3f0401).unwrap(); // ushr v1.2s,v0.2s,#1
        assert_eq!(vp.frame.vectors[1], 0x7fffffff7fffffff);
        vp.simd(0x0f215422).unwrap(); // shl v2.2s,v1.2s,#1
        assert_eq!(vp.frame.vectors[2], vp.frame.vectors[0]);
    }

    #[test]
    fn signed_move_respects_destination_width() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.frame.vectors[1] = 0x8001_0000_0000_00fe;
        vp.simd(0x0e012c20).unwrap(); // smov w0, v1.b[0]
        assert_eq!(vp.frame.x[0], 0xffff_fffe);
        vp.simd(0x4e0e2c20).unwrap(); // smov x0, v1.h[3]
        assert_eq!(vp.frame.x[0], 0xffff_ffff_ffff_8001);
        assert!(vp.simd(0x0e042c20).is_err());
    }

    #[test]
    fn float_to_integer_rounding() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.regs.insert(FPCR, 3 << 22); // Explicit conversions ignore FPCR.RMode.

        vp.frame.vectors[8] = 1_000_000_000.5f64.to_bits().into();
        vp.simd(0x9e640114).unwrap(); // fcvtas x20,d8
        assert_eq!(vp.frame.x[20], 1_000_000_001);

        vp.frame.vectors[0] = (-2.5f64).to_bits().into();
        vp.simd(0x9e640016).unwrap(); // fcvtas x22,d0
        assert_eq!(vp.frame.x[22], (-3i64) as u64);

        for (word, expected) in [
            (0x1e600001, -2i32), // fcvtns w1,d0
            (0x1e640001, -3),    // fcvtas
            (0x1e680001, -2),    // fcvtps
            (0x1e700001, -3),    // fcvtms
            (0x1e780001, -2),    // fcvtzs
        ] {
            vp.simd(word).unwrap();
            assert_eq!(vp.frame.x[1], expected as u32 as u64);
        }

        assert_eq!(vp.regs[&FPSR], 1 << 4); // IXC
    }

    #[test]
    fn float_to_integer_limits_and_lanes() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.frame.vectors[1] = pack([2.5, -1.0, f32::NAN, f32::INFINITY].map(f32::to_bits));
        vp.simd(0x6e21c821).unwrap(); // fcvtau v1.4s,v1.4s
        assert_eq!(words(vp.frame.vectors[1]), [3, 0, 0, u32::MAX]);
        assert_eq!(vp.regs[&FPSR], 0x11); // IXC and IOC

        vp.frame.vectors[1] = pack([2.5, -2.5, 1.0, 1.0].map(f32::to_bits));
        vp.simd(0x0e21c821).unwrap(); // fcvtas v1.2s,v1.2s
        assert_eq!(words(vp.frame.vectors[1]), [3, (-3i32) as u32, 0, 0]);
        assert!(vp.simd(0x0e61c821).is_err()); // reserved 1D

        vp.frame.vectors[1] = 1; // smallest positive subnormal
        vp.regs.insert(FPCR, 1 << 24); // FZ
        vp.simd(0x1e290020).unwrap(); // fcvtpu w0,s1
        assert_eq!(vp.frame.x[0], 0);
        assert_eq!(vp.regs[&FPSR], 0x91); // IDC accumulates
    }

    #[test]
    fn integer_to_float_scalar_sources() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.frame.x[1] = 17;
        vp.frame.vectors[1] = (-7i128) as u128;
        vp.simd(0x5e21d821).unwrap(); // scvtf s1,s1
        assert_eq!(vp.frame.vectors[1], u128::from((-7f32).to_bits()));
        assert_eq!(vp.frame.x[1], 17);

        vp.frame.vectors[1] = u128::MAX;
        vp.simd(0x7e21d820).unwrap(); // ucvtf s0,s1
        assert_eq!(vp.frame.vectors[0], u128::from(4_294_967_296f32.to_bits()));
        vp.simd(0x5e61d820).unwrap(); // scvtf d0,d1
        assert_eq!(vp.frame.vectors[0], u128::from((-1f64).to_bits()));
        vp.simd(0x7e61d820).unwrap(); // ucvtf d0,d1
        assert_eq!(vp.frame.vectors[0], u128::from((u64::MAX as f64).to_bits()));

        // One above a halfway point. Going through f64 would round down.
        vp.frame.x[1] = (1 << 63) + (1 << 39) + 1;
        vp.simd(0x9e230020).unwrap(); // ucvtf s0,x1
        assert_eq!(vp.frame.vectors[0], 0x5f000001);
        vp.simd(0x1e230020).unwrap(); // ucvtf s0,w1
        assert_eq!(vp.frame.vectors[0], u128::from(1f32.to_bits()));
    }

    #[test]
    fn integer_to_float_vector_lanes() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.frame.vectors[1] = pack([u32::MAX, 16_777_217, 16_777_219, 0x80000000]);
        vp.simd(0x0e21d820).unwrap(); // scvtf v0.2s,v1.2s
        assert_eq!(words(vp.frame.vectors[0]), [0xbf800000, 0x4b800000, 0, 0]);
        vp.simd(0x6e21d821).unwrap(); // ucvtf v1.4s,v1.4s
        assert_eq!(
            words(vp.frame.vectors[1]),
            [0x4f800000, 0x4b800000, 0x4b800002, 0x4f000000]
        );

        vp.frame.vectors[1] = (1 << 127) | 3;
        vp.simd(0x4e61d820).unwrap(); // scvtf v0.2d,v1.2d
        assert_eq!(vp.frame.vectors[0], 0xc3e0000000000000_4008000000000000);
        vp.simd(0x6e61d820).unwrap(); // ucvtf v0.2d,v1.2d
        assert_eq!(vp.frame.vectors[0], 0x43e0000000000000_4008000000000000);

        let before = vp.frame.vectors;
        assert!(vp.simd(0x0e61d820).is_err()); // reserved 1D
        assert!(vp.simd(0x2e61d820).is_err());
        assert_eq!(vp.frame.vectors, before);

        vp.regs.insert(FPCR, 1 << 22); // Round toward positive infinity.
        vp.frame.vectors[1] = 16_777_217;
        vp.simd(0x5e21d821).unwrap(); // scvtf s1,s1
        assert_eq!(vp.frame.vectors[1], u128::from(16_777_218f32.to_bits()));

        vp.frame.vectors[1] = (1 << 53) + 1;
        vp.simd(0x4e61d820).unwrap(); // scvtf v0.2d,v1.2d
        assert_eq!(
            vp.frame.vectors[0],
            u128::from(9_007_199_254_740_994f64.to_bits())
        );
    }

    #[test]
    fn restore_fp_compare_convert_and_fused_arithmetic() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.frame.x[1] = (-7i32) as u32 as u64;
        vp.simd(0x1e220020).unwrap(); // scvtf s0,w1
        assert_eq!(vp.frame.vectors[0], u128::from((-7f32).to_bits()));
        vp.simd(0x1e620020).unwrap(); // scvtf d0,w1
        vp.simd(0x1e602008).unwrap(); // fcmp d0,#0.0
        assert_eq!(vp.frame.nzcv, [1, 0, 0, 0]);
        vp.frame.vectors[1] = 2f64.to_bits().into();
        vp.simd(0x1e604c22).unwrap(); // fcsel d2,d1,d0,mi
        assert_eq!(vp.frame.vectors[2], vp.frame.vectors[1]);
        vp.simd(0x1f418800).unwrap(); // fmsub d0,d0,d1,d2
        assert_eq!(vp.frame.vectors[0], 16f64.to_bits() as u128);
        vp.simd(0x9e780009).unwrap();
        assert_eq!(vp.frame.x[9], 16);
        vp.frame.vectors[1] = f64::NAN.to_bits().into();
        vp.simd(0x1e612000).unwrap();
        assert_eq!(vp.frame.nzcv, [0, 0, 1, 1]);
        vp.frame.vectors[1] = pack([2.9, -3.7, 99.9, 1.0].map(f32::to_bits));
        vp.simd(0x0ea1b820).unwrap();
        assert_eq!(words(vp.frame.vectors[0]), [2, (-3i32) as u32, 0, 0]);
    }

    #[test]
    fn restore_conditional_compare_and_literal_flags() {
        let mut vp = Vp::for_test(BASE, 4);
        for (lhs, rhs, flags) in [
            (-2.5f64, 1.0f64, [1, 0, 0, 0]),
            (-0.0, 0.0, [0, 1, 1, 0]),
            (f64::INFINITY, 1.0, [0, 0, 1, 0]),
            (f64::NAN, 1.0, [0, 0, 1, 1]),
        ] {
            vp.frame.nzcv = [0; 4];
            vp.frame.vectors[0] = lhs.to_bits().into();
            vp.frame.vectors[1] = rhs.to_bits().into();
            let before = vp.frame.vectors;
            vp.simd(0x1e611400).unwrap(); // update_iBoot: fccmp d0,d1,#0,ne
            assert_eq!(vp.frame.nzcv, flags);
            assert_eq!(vp.frame.vectors, before);
            assert_eq!(vp.regs.get(&FPSR).copied().unwrap_or(0), 0);
        }

        // A false predicate must not consume the signaling NaN or the
        // subnormal operand, even with exceptions enabled.
        vp.regs.insert(FPCR, FPCR_FZ | 0x9f00);
        vp.regs.insert(FPSR, FPSR_IXC);
        vp.frame.vectors[0] = 0x7f800001;
        vp.frame.vectors[1] = 1;
        for imm in 0..16 {
            vp.frame.nzcv = [0; 4];
            vp.simd(0x1e210410 | imm).unwrap(); // fccmpe s0,s1,#imm,eq
            let expected = [8, 4, 2, 1].map(|mask| u8::from(imm & mask != 0));
            assert_eq!(vp.frame.nzcv, expected);
            assert_eq!(vp.regs[&FPSR], FPSR_IXC);
        }

        let previous = vp.frame.nzcv;
        assert!(vp.simd(0x1e210416).is_err()); // true, enabled exception
        assert_eq!(vp.frame.nzcv, previous);
        assert_eq!(vp.regs[&FPSR], FPSR_IXC);

        vp.regs.insert(FPCR, FPCR_FZ);
        vp.simd(0x1e210406).unwrap(); // FCCMP signals on sNaN
        assert_eq!(vp.frame.nzcv, [0, 0, 1, 1]);
        assert_eq!(vp.regs[&FPSR], FPSR_IOC | FPSR_IXC | FPSR_IDC);

        vp.regs.insert(FPSR, 0);
        vp.frame.vectors[0] = f64::NAN.to_bits().into();
        vp.frame.vectors[1] = 0;
        vp.simd(0x1e611413).unwrap(); // FCCMPE signals even on qNaN
        assert_eq!(vp.regs[&FPSR], FPSR_IOC);

        vp.frame.vectors[0] = 0xbc00; // -1 in binary16
        vp.simd(0x1ee1140a).unwrap();
        assert_eq!(vp.frame.nzcv, [1, 0, 0, 0]);
        assert!(vp.simd(0x1ea11400).is_err()); // reserved FP type
    }

    #[test]
    fn fp_indexed_and_fused_operands() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.frame.vectors[0] = 1f32.to_bits().into();
        vp.frame.vectors[1] = 2f32.to_bits().into();
        vp.frame.vectors[18] = 3f32.to_bits().into();
        vp.simd(0x1f120020).unwrap(); // fmadd s0,s1,s18,s0
        assert_eq!(vp.frame.vectors[0], u128::from(7f32.to_bits()));

        vp.frame.vectors[0] = pack([1.0, 2.0, 3.0, 4.0].map(f32::to_bits));
        vp.frame.vectors[1] = pack([2.0f32.to_bits(); 4]);
        vp.simd(0x4fa01820).unwrap(); // fmla v0.4s,v1.4s,v0.s[3]
        assert_eq!(
            words(vp.frame.vectors[0]),
            [9.0, 10.0, 11.0, 12.0].map(f32::to_bits)
        );

        vp.frame.vectors[0] = 0;
        vp.frame.vectors[1] = pack([1.0, 2.0, 3.0, 4.0].map(f32::to_bits));
        vp.frame.vectors[2] = pack([3.0, 4.0, 5.0, 6.0].map(f32::to_bits));
        vp.simd(0x6f823820).unwrap(); // fcmla v0.4s,v1.4s,v2.s[1],#90
        assert_eq!(
            words(vp.frame.vectors[0]),
            [-12.0, 10.0, -24.0, 20.0].map(f32::to_bits)
        );
        assert_eq!(vp.regs.get(&FPSR).copied().unwrap_or(0), 0);
    }

    #[test]
    fn fp_estimates_and_half_conversions() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.frame.vectors[1] = 1f32.to_bits().into();
        vp.simd(0x5ea1d820).unwrap(); // frecpe s0,s1
        assert_eq!(vp.frame.vectors[0], 0x3f7f8000);
        vp.simd(0x7ea1d820).unwrap(); // frsqrte s0,s1
        assert_eq!(vp.frame.vectors[0], 0x3f7f8000);

        vp.regs.insert(FPCR, FPCR_FZ16); // FZ16 does not flush FCVT
        vp.frame.vectors[1] = 1;
        vp.simd(0x1ee24020).unwrap(); // fcvt s0,h1
        assert_eq!(vp.frame.vectors[0], 0x33800000);

        vp.frame.vectors[1] = 0xbc00;
        vp.simd(0x5f14fc20).unwrap(); // fcvtzs h0,h1,#12
        assert_eq!(vp.frame.vectors[0], 0xf000);

        vp.frame.vectors[1] = 0x3f818000;
        vp.simd(0x1e634020).unwrap(); // bfcvt h0,s1, tie to even
        assert_eq!(vp.frame.vectors[0], 0x3f82);
        assert_eq!(vp.regs[&FPSR], FPSR_IXC);
    }

    #[test]
    fn saturating_and_widening_writes() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.regs.insert(FPSR, FPSR_IXC);
        vp.frame.vectors[0] = 0x1234;
        vp.frame.vectors[1] = pack([0x8000, 0xffff7fff, 3, 0xffffffff]);
        vp.simd(0x4e614820).unwrap(); // sqxtn2 v0.8h,v1.4s
        assert_eq!(vp.frame.vectors[0], 0xffff000380007fff_0000000000001234);
        assert_eq!(vp.regs[&FPSR], FPSR_QC | FPSR_IXC);

        vp.frame.vectors[0] = pack([10; 4]);
        vp.frame.vectors[1] = 0xfffefffefffefffe_0000000000000000;
        vp.frame.vectors[2] = 0x0003000300030003_0000000000000000;
        vp.simd(0x4e628020).unwrap(); // smlal2 v0.4s,v1.8h,v2.8h
        assert_eq!(words(vp.frame.vectors[0]), [4; 4]);
        assert_eq!(vp.regs[&FPSR], FPSR_QC | FPSR_IXC);

        vp.frame.vectors[1] = pack([0x80000000; 4]);
        vp.frame.vectors[2] = vp.frame.vectors[1];
        vp.simd(0x6ea2b420).unwrap(); // sqrdmulh v0.4s,v1.4s,v2.4s
        assert_eq!(words(vp.frame.vectors[0]), [0x7fffffff; 4]);
    }

    #[test]
    fn scalar_floating_point() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.simd(0x1e6f1000).unwrap(); // fmov d0,#1.5
        vp.simd(0x1e201001).unwrap(); // fmov s1,#2
        vp.simd(0x1e22c021).unwrap(); // fcvt d1,s1
        vp.simd(0x1e610802).unwrap(); // fmul d2,d0,d1
        assert_eq!(vp.frame.vectors[2], u128::from(3.0f64.to_bits()));

        vp.regs.insert(FPCR, 1 << 22);
        vp.frame.vectors[0] = 1.0f64.to_bits().into();
        vp.frame.vectors[1] = 1;
        vp.simd(0x1e612802).unwrap(); // fadd d2,d0,d1
        assert_eq!(vp.frame.vectors[2], u128::from(1f64.to_bits() + 1));
        assert_eq!(vp.regs[&FPSR], FPSR_IXC);
    }

    #[test]
    fn restore_instructions_match_unicorn() {
        // Independent, single-instruction results from Unicorn 2.1.4 (CPU_MAX).
        let mut vp = Vp::for_test(BASE, 4);
        for (opcode, expected) in [
            (0x6e31a820, 0x00000000000000000000000000000001),
            (0x6e30a820, 0x000000000000000000000000000000d1),
            (0x6e223420, 0x0000000000ff0000ff00000000ffff00),
            (0x6e223c20, 0x0000000000ff0000ff00000000ffff00),
            (0x6e228c20, 0x00000000000000000000000000000000),
            (0x4e209820, 0x00000000000000000000000000000000),
            (0x6f08a420, 0x000600780049008e002100c2000100b9),
            (0x2f10a420, 0x00000ea50000bb8e00008ed10000c848),
            (0x0f20a420, 0x000000000ea5bb8effffffff8ed1c848),
            (0x4eb1b820, 0x000000000000000000000000c5b1cf1d),
            (0x4e821820, 0xfe13fabc9b005a5a21c201b98ed1c848),
            (0x4e825820, 0x91c7c89305c1dcdc0678498e0ea5bb8e),
            (0x4e022820, 0xc778938e13c2bcb9c1a5dc8e00d15a48),
            (0x4e026820, 0x9106c849fe21fa01050edcbb9b8e5ac8),
            (0x4e422820, 0xc893498efabc01b9dcdcbb8e5a5ac848),
            (0x4e426820, 0x91c70678fe1321c205c10ea59b008ed1),
            (0x4e822820, 0xfe13fabc21c201b99b005a5a8ed1c848),
            (0x4e826820, 0x91c7c8930678498e05c1dcdc0ea5bb8e),
            (0x4ec22820, 0x05c1dcdc9b005a5a0ea5bb8e8ed1c848),
            (0x4ec26820, 0x91c7c893fe13fabc0678498e21c201b9),
            (0x0e022820, 0x0000000000000000c1a5dc8e00d15a48),
            (0x0e026820, 0x0000000000000000050edcbb9b8e5ac8),
            (0x0e422820, 0x0000000000000000dcdcbb8e5a5ac848),
            (0x0e426820, 0x000000000000000005c10ea59b008ed1),
            (0x0e822820, 0x00000000000000009b005a5a8ed1c848),
            (0x0e826820, 0x000000000000000005c1dcdc0ea5bb8e),
            (0x4e823820, 0x05c1dcdc0ea5bb8e9b005a5a8ed1c848),
            (0x4e827820, 0x91c7c8930678498efe13fabc21c201b9),
            (0x4f3a8420, 0x388708063a3b47210788d7783f004332),
            (0x0f3a8420, 0x0000000000000000388708063a3b4721),
            (0x6e621c20, 0x8660498fa8c3f3b906c19b8c8e005848),
            (0x4f047400, 0x97a7913cd6d009af8788d778bf004332),
            (0x6e080420, 0x17a7913c56d009af0ea5bb8e8ed1c848),
            (0x6ee0f820, 0x8678498e21c201b98ea5bb8e8ed1c848),
            (0x6ee21c20, 0x17bf811c57d009ad0fa4f75a1fd1c212),
            (0x6ea21c20, 0x066059ae20c201bb06899bacae004968),
            (0x5ef1b820, 0x0000000000000000151e051cb093ca01),
            (0x2f82a020, 0x08de5dba6433dbec567936ab8e29b950),
            (0x6e200820, 0x8e497806b901c2218ebba50e48c8d18e),
            (0x5e280820, 0x00000000000000000000000023b47212),
            (0x5e281820, 0xe9d8c088a15080424c95ad82634bf178),
            (0x5e023020, 0x88c5e22126123b5b15ee9a98f2d010c7),
            (0x5e020020, 0x48206285dbdaae96441d85a6dffad5be),
            (0x5e021020, 0x143676356835c1f94ec0fee5a6eb3c36),
            (0x5e022020, 0x4856c68998232d1e683ca483e40323a6),
            (0x5e282820, 0x0a7d4a69f564c29b5da54c0a04204dd5),
            (0x5e026020, 0xb95fc4ab1a5ffc4a46caa45acfdc62f5),
            (0x5e024020, 0xc3a84a6cce900427303a1949d09393bb),
            (0x5e025020, 0x2f8af8fcd79bd41f751bf4bfa6f64382),
            (0x4e284820, 0xf5d83d37013e6147c89e304282c950da),
            (0x4e285820, 0x56fabf3ee351b8ff02efced640392dbd),
            (0x4e286820, 0xb43d92a25144c7898b76197ac6b0258c),
            (0x4e287820, 0x2c770ae83f5da990f546674a6740847c),
            (0x5e010420, 0x00000000000000000000000000000048),
            (0x4f210420, 0x000000000000000000000000ffffffff),
            (0x4ee2e020, 0x035f6bdb8302fd398e6118ac0fb3311c),
            (0x0ee2e020, 0x0030c21921fc6ed79919e74a69071450),
            (0x7e61d820, 0x000000000000000043ad4b771d1da391),
            (0x6e829420, 0x17a87c7c56d0c1a9078a6edf3f00f8cc),
            (0x6ea02820, 0x00000000283a4b47000000009d7783d6),
            (0x6ea06820, 0x17a7913c7f0a54f60788d778dc77c708),
            (0x6f7f1420, 0x1ae3b60367b10a8b0edbb53f86692756),
            (0x4f201420, 0x17a7913c56d009af0788d7783f004331),
            (0x0ea29c20, 0x00000000000000002fa936088e29b950),
            (0x0ea29420, 0x000000000000000037320d80cd29fc82),
            (0x6e629420, 0x185f64b2596a1bd3c423a170b40089e2),
            (0x2ea2c020, 0x0054543f2fa93608567936ab8e29b950),
            (0x6e22c020, 0x03665d483908518a20be0e6600fa87dc),
            (0x4e228c20, 0x00ffffffffff00ffffffffffff00ffff),
            (0x4ea28c20, 0xffffffffffffffffffffffffffffffff),
            (0x4ea0a820, 0x000000000000000000000000ffffffff),
            (0x4ee21c20, 0x6e787fee21ee05fbfebfbbafeeffeded),
            (0x0ea00820, 0x00000000000000008ed1c8480ea5bb8e),
            (0x4e600820, 0x01b921c2498e0678c8488ed1bb8e0ea5),
            (0x6ea26420, 0x91c7c893fe13fabc0ea5bb8e9b005a5a),
            (0x0e226c20, 0x000000000000000005a5bb8e8ed1c848),
            (0x1e614020, 0x00000000000000008ea5bb8e8ed1c848),
            (0x1e214020, 0x0000000000000000000000000ed1c848),
            (0x1e60c020, 0x00000000000000000ea5bb8e8ed1c848),
            (0x1e20c020, 0x0000000000000000000000000ed1c848),
            (0xce020020, 0x801810218901f2aa0cecb02a2ad1d120),
            (0xce220020, 0x8638010d89c1f3a90ee4b30a0ed1d000),
            (0xce628c20, 0x25f7d8a9dde5f4c005260237b8d17cfc),
            (0xce821420, 0x2cbdfc08eefe8fd8905b233a90ae8c90),
            (0x2ea21020, 0x0678498e2783de950ea5bb8f29d222a2),
            (0x6ea21020, 0x0678498eb389ca4c0ea5bb8f8ce5c304),
            (0x2ea28020, 0x17fbe57b86793fb75e020e23cd29fc82),
            (0x6ea28020, 0x1b56bf78a2bb36392909f7a42de3310e),
            (0x2ea2a020, 0x17533cfd2726d3a7b10fa0ccb0d689e2),
            (0x6f07f600, 0xbff0000000000000bff0000000000000),
            (0x4ee23c20, 0xffffffffffffffffffffffffffffffff),
            (0x4e223420, 0xffffff00ff00ff00ff00000000000000),
            (0x4f03f600, 0x3f8000003f8000003f8000003f800000),
            (0x0f829020, 0x00000000000000008000000000000000),
            (0x1f420020, 0x00000000000000000788d7783f004332),
            (0x1f428020, 0x00000000000000000788d7783f004332),
            (0x1e64c020, 0x00000000000000003ff0000000000000),
            (0x1e654020, 0x00000000000000000000000000000000),
            (0x1e65c020, 0x00000000000000000000000000000000),
            (0x4ee2bc20, 0x9789a57099145516151e051cb093ca01),
            (0x4eb0a820, 0x00000000000000000000000021c201b9),
            (0x2ea2a420, 0x00000000000000009b005a5a8ed1c848),
            (0x4e22ac20, 0x9193febcc1dc9b5a068ec2b9a58e8ec8),
        ] {
            if opcode & 0xffffcc00 == 0x4e284800 && !is_x86_feature_detected!("aes") {
                continue;
            }
            vp.frame.vectors[..3].copy_from_slice(&[
                0x17a7913c56d009af0788d7783f004332,
                0x0678498e21c201b90ea5bb8e8ed1c848,
                0x91c7c893fe13fabc05c1dcdc9b005a5a,
            ]);
            vp.simd(opcode).unwrap();
            assert_eq!(vp.frame.vectors[0], expected, "opcode {opcode:#x}");
        }
    }
}
