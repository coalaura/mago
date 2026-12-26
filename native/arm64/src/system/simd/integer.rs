//! Advanced SIMD integer arithmetic. Use i128 as a common extended lane for
//! both signed and unsigned sources, then truncate or saturate on writeback.
use super::{FPSR, FPSR_QC, Vp, write_half};
use anyhow::{Result, ensure};

fn lane(src: u128, index: u32, bits: u32, signed: bool) -> i128 {
    let shift = 128 - bits;
    let value = (src >> (index * bits)) << shift;
    if signed {
        (value as i128) >> shift
    } else {
        (value >> shift) as i128
    }
}

fn pack(count: u32, bits: u32, mut op: impl FnMut(u32) -> i128) -> u128 {
    let mask = (1u128 << bits) - 1;
    let mut value = 0;
    for i in 0..count {
        value |= ((op(i) as u128) & mask) << (i * bits);
    }
    value
}

fn shift_right(value: i128, shift: u32, round: bool) -> i128 {
    if round && shift > 0 {
        (value + (1i128 << (shift - 1))) >> shift
    } else {
        value >> shift
    }
}

fn widening_op(w: u32) -> Option<u32> {
    let op = w >> 12 & 15;
    if w & 0x8f200c00 == 0x0e200000 {
        return match op {
            0..=3 | 5 | 7 | 8 | 10 | 12 => Some(op),
            9 | 11 | 13 if w & (1 << 29) == 0 => Some(op),
            _ => None,
        };
    }

    // Indexed multiply forms encode the same operations in bits 15:13.
    let multiply = matches!(w & 0x8f00f400, 0x0f002000 | 0x0f006000 | 0x0f00a000);
    let doubling = matches!(w & 0xaf00f400, 0x0f003000 | 0x0f007000 | 0x0f00b000);
    (multiply || doubling).then_some(7 + (op >> 1))
}

#[derive(Default)]
struct Saturation {
    occurred: bool,
}

impl Saturation {
    fn clamp(&mut self, x: i128, bits: u32, signed: bool) -> i128 {
        let limit = 1i128 << (bits - u32::from(signed));
        let result = x.clamp(if signed { -limit } else { 0 }, limit - 1);
        self.occurred |= result != x;
        result
    }

    fn register_shift(&mut self, w: u32, value: i128, shift: i8, bits: u32, signed: bool) -> i128 {
        if shift < 0 {
            let round = w & 0x1000 != 0;
            let amount = u32::from(shift.unsigned_abs());
            if amount > bits {
                return if round { 0 } else { value >> bits };
            }
            return shift_right(value, amount, round);
        }

        // A shift >= the lane width saturates every nonzero input. Keep
        // only its sign in that case to avoid overflowing the host lane.
        let shift = shift as u32;
        let saturate = w & 0x800 != 0;
        if shift >= bits {
            if !saturate {
                return 0;
            }
            return self.clamp(value.signum() << bits, bits, signed);
        }

        let result = value << shift;
        if saturate {
            self.clamp(result, bits, signed)
        } else {
            result
        }
    }

    fn widening_product(&mut self, op: u32, product: i128, acc: i128, bits: u32, double: bool) -> i128 {
        // Doubling forms saturate both the product and the accumulation.
        let product = if double {
            self.clamp(2 * product, bits, true)
        } else {
            product
        };
        let result = match op & !1 {
            8 => acc + product,
            10 => acc - product,
            _ => product,
        };
        if double {
            self.clamp(result, bits, true)
        } else {
            result
        }
    }
}

impl Vp {
    fn indexed_integer(&self, w: u32, b: u128, bits: u32, signed: bool) -> i128 {
        let high = w >> 11 & 1;
        if bits == 16 {
            // Indexed H instructions use the M bit as part of the element number.
            let src = self.frame.vectors[(w >> 16 & 15) as usize];
            lane(src, 4 * high + (w >> 20 & 3), 16, signed)
        } else {
            lane(b, 2 * high + (w >> 21 & 1), 32, signed)
        }
    }

    pub(super) fn integer(&mut self, w: u32, a: u128, b: u128) -> Result<Option<u128>> {
        let q = w & (1 << 30) != 0;
        let scalar = w & (1 << 28) != 0;
        let signed = w & (1 << 29) == 0;
        let bits = 8 << (w >> 22 & 3);
        let width = if q { 128 } else { 64 };
        let count = if scalar { 1 } else { width / bits };
        let dst = self.frame.vectors[(w & 31) as usize];
        let mut sat = Saturation::default();

        let imm = (w >> 16) & 127;
        let key = w & 0x8f20fc00;
        let multi = w & 0x8f3ffc00;
        let shift_key = w & 0x8f80fc00;
        let indexed = w & (1 << 24) != 0;
        let high = q && !scalar;
        let slice = |value: u128| if high { value >> 64 } else { value };

        let value = if matches!(w & 0xbf00f400, 0x0f008000 | 0x2f000000 | 0x2f004000) {
            // MUL, MLA and MLS by element.
            ensure!(matches!(bits, 16 | 32), "invalid indexed multiply size");
            let factor = self.indexed_integer(w, b, bits, signed);
            pack(count, bits, |i| {
                let product = lane(a, i, bits, signed) * factor;
                let acc = lane(dst, i, bits, false);
                if signed {
                    product
                } else if w & 0x4000 == 0 {
                    acc + product
                } else {
                    acc - product
                }
            })
        } else if key == 0x0e20b400
            || matches!(
                w & 0xaf00f400,
                0x0f00c000 | 0x0f00d000 | 0x2f00d000 | 0x2f00f000
            )
            || matches!(w & 0xaf20fc00, 0x2e008400 | 0x2e008c00)
        {
            // SQDMULH, SQRDMULH and rounding doubling accumulate/subtract.
            ensure!(
                matches!(bits, 16 | 32) && (!scalar || q),
                "invalid doubling multiply size"
            );
            let accumulate = if indexed { !signed } else { key != 0x0e20b400 };
            let round = if indexed { w & 0x1000 != 0 } else { !signed };
            let subtract = if indexed {
                w & 0x2000 != 0
            } else {
                w & 0x800 != 0
            };
            let factor = if indexed {
                self.indexed_integer(w, b, bits, true)
            } else {
                0
            };

            pack(count, bits, |i| {
                let x = lane(a, i, bits, true);
                let y = if indexed {
                    factor
                } else {
                    lane(b, i, bits, true)
                };
                let acc = if accumulate {
                    lane(dst, i, bits, true) << bits
                } else {
                    0
                };
                let product = x * y * 2;
                let result = if accumulate && subtract {
                    acc - product
                } else {
                    acc + product
                };
                sat.clamp(shift_right(result, bits, round), bits, true)
            })
        } else if let Some(op) = widening_op(w) {
            // Widening arithmetic. Q selects the upper source half, except
            // that ADDW/SUBW always read the full-width first register.
            let double = op >= 8 && w & 0x1000 != 0;
            let valid_size = bits < 64 && (bits >= 16 || !(indexed || double));
            ensure!(valid_size && (!scalar || (double && q)), "invalid widening arithmetic");
            let factor = if indexed {
                self.indexed_integer(w, b, bits, signed)
            } else {
                0
            };
            let size = 2 * bits;
            let count = if scalar { 1 } else { 128 / size };
            let (left, left_bits) = if matches!(op, 1 | 3) {
                (a, size)
            } else {
                (slice(a), bits)
            };
            let right = slice(b);

            pack(count, size, |i| {
                let x = lane(left, i, left_bits, signed);
                let y = if indexed {
                    factor
                } else {
                    lane(right, i, bits, signed)
                };
                let acc = lane(dst, i, size, signed);
                match op {
                    0 | 1 => x + y,
                    2 | 3 => x - y,
                    5 => acc + (x - y).abs(),
                    7 => (x - y).abs(),
                    _ => sat.widening_product(op, x * y, acc, size, double),
                }
            })
        } else if !scalar && matches!(key, 0x0e204000 | 0x0e206000) {
            // (R)ADDHN and (R)SUBHN.
            ensure!(bits < 64, "invalid narrowing add/subtract");
            let result = pack(64 / bits, bits, |i| {
                let x = lane(a, i, 2 * bits, false);
                let y = lane(b, i, 2 * bits, false);
                let sum = if w & 0x2000 == 0 { x + y } else { x - y };
                shift_right(sum, bits, !signed)
            });
            write_half(dst, result, high)
        } else if !scalar && !signed && multi == 0x0e213800 {
            ensure!(bits < 64, "invalid SHLL size");
            pack(64 / bits, bits * 2, |i| {
                lane(slice(a), i, bits, false) << bits
            })
        } else if multi == 0x0e214800 || (!signed && multi == 0x0e212800) {
            // SQXTN, UQXTN, SQXTUN.
            ensure!(bits < 64 && (!scalar || q), "invalid saturating narrow");
            let count = if scalar { 1 } else { 64 / bits };
            let source_signed = signed || multi == 0x0e212800;
            let result = pack(count, bits, |i| {
                sat.clamp(lane(a, i, bits * 2, source_signed), bits, signed)
            });
            write_half(dst, result, high)
        } else if imm >= 8 && shift_key & !0x1800 == 0x0f008400 {
            // Narrowing right shifts. U selects unsigned results for the
            // saturating forms; SHRN and RSHRN simply truncate.
            let size = 1 << imm.ilog2();
            let saturate = !signed || w & 0x1000 != 0;
            ensure!(
                size < 64 && (!scalar || (q && saturate)),
                "invalid narrowing shift"
            );
            let count = if scalar { 1 } else { 64 / size };
            let shift = 2 * size - imm;
            let round = w & 0x800 != 0;
            let result = pack(count, size, |i| {
                let x = lane(a, i, 2 * size, signed || w & 0x1000 == 0);
                let shifted = shift_right(x, shift, round);
                if saturate {
                    sat.clamp(shifted, size, signed)
                } else {
                    shifted
                }
            });
            write_half(dst, result, high)
        } else if imm >= 8 && shift_key & !0x7000 == 0x0f000400 {
            // Immediate shifts, including SRI/SLI insertion and accumulation.
            let size = 1 << imm.ilog2();
            let op = w >> 12 & 7;
            ensure!(
                (q || (!scalar && size < 64))
                    && (!scalar || size == 64 || op >= 6)
                    && (!signed || !matches!(op, 4 | 6)),
                "invalid shift immediate"
            );
            let count = if scalar { 1 } else { width / size };
            let left = imm - size;
            let right = size - left;
            pack(count, size, |i| {
                let x = lane(a, i, size, signed || op == 6);
                let acc = lane(dst, i, size, false);
                match op {
                    0..=3 => shift_right(x, right, op >= 2) + if op & 1 != 0 { acc } else { 0 },
                    4 => (x >> right) | (acc >> left << left),
                    5 if signed => x << left,
                    5 => (x << left) | (acc & ((1 << left) - 1)),
                    _ => sat.clamp(x << left, size, signed),
                }
            })
        } else if matches!(key, 0x0e204400 | 0x0e204c00 | 0x0e205400 | 0x0e205c00) {
            let saturate = w & 0x800 != 0;
            ensure!(
                (q || (!scalar && bits < 64)) && (!scalar || bits == 64 || saturate),
                "invalid register shift"
            );
            pack(count, bits, |i| {
                let x = lane(a, i, bits, signed);
                let shift = (b >> (i * bits)) as i8;
                sat.register_shift(w, x, shift, bits, signed)
            })
        } else if matches!(key, 0x0e200c00 | 0x0e202c00) || multi == 0x0e203800 {
            ensure!(
                q || (!scalar && bits < 64),
                "invalid saturating arithmetic size"
            );
            pack(count, bits, |i| {
                let (x, y) = if multi == 0x0e203800 {
                    (lane(dst, i, bits, signed), lane(a, i, bits, !signed))
                } else {
                    (lane(a, i, bits, signed), lane(b, i, bits, signed))
                };
                sat.clamp(if key == 0x0e202c00 { x - y } else { x + y }, bits, signed)
            })
        } else if !scalar
            && matches!(
                key,
                0x0e200400 | 0x0e201400 | 0x0e202400 | 0x0e207400 | 0x0e207c00
            )
        {
            ensure!(bits < 64, "invalid halving or absolute difference size");
            pack(count, bits, |i| {
                let x = lane(a, i, bits, signed);
                let y = lane(b, i, bits, signed);
                match key {
                    0x0e200400 => (x + y) >> 1,
                    0x0e201400 => (x + y + 1) >> 1,
                    0x0e202400 => (x - y) >> 1,
                    0x0e207400 => (x - y).abs(),
                    _ => lane(dst, i, bits, false) + (x - y).abs(),
                }
            })
        } else if !scalar && matches!(multi, 0x0e202800 | 0x0e206800 | 0x0e303800) {
            ensure!(bits < 64, "invalid widening sum");
            if multi == 0x0e303800 {
                ensure!(bits != 32 || q, "invalid ADDLV size");
                pack(1, 2 * bits, |_| {
                    (0..count).map(|i| lane(a, i, bits, signed)).sum()
                })
            } else {
                pack(count / 2, 2 * bits, |i| {
                    let d = if w & 0x4000 != 0 {
                        lane(dst, i, 2 * bits, signed)
                    } else {
                        0
                    };
                    d + lane(a, 2 * i, bits, signed) + lane(a, 2 * i + 1, bits, signed)
                })
            }
        } else if matches!(multi, 0x0e207800 | 0x0e20b800) {
            let saturate = multi == 0x0e207800;
            ensure!(
                (q || (!scalar && bits < 64)) && (!scalar || saturate || bits == 64),
                "invalid ABS/NEG width"
            );
            pack(count, bits, |i| {
                let x = lane(a, i, bits, true);
                let v = if signed { x.abs() } else { -x };
                if saturate {
                    sat.clamp(v, bits, true)
                } else {
                    v
                }
            })
        } else if !scalar && multi == 0x0e204800 {
            ensure!(bits < 64, "invalid leading count");
            pack(count, bits, |i| {
                let x = lane(a, i, bits, signed);
                let v = if x < 0 { !x } else { x };
                i128::from(v.leading_zeros() - (128 - bits) - u32::from(signed))
            })
        } else if !scalar && matches!(w & 0xbffffc00, 0x0e201800 | 0x2e600800 | 0x2e605800) {
            if multi == 0x0e205800 {
                pack(width / 8, 8, |i| {
                    i128::from(((a >> (i * 8)) as u8).reverse_bits())
                })
            } else {
                pack(count, bits, |i| lane(a, i ^ 1, bits, false))
            }
        } else if matches!(w & 0xbfe0fc00, 0x0e809400 | 0x2e809400 | 0x0e809c00)
            || matches!(
                w & 0xbfc0f400,
                0x0f80e000 | 0x2f80e000 | 0x0f80f000 | 0x0f00f000
            )
        {
            // SDOT / UDOT / USDOT / SUDOT.
            let mixed = if indexed {
                w & 0x1000 != 0
            } else {
                w & 0x800 != 0
            };
            let first_signed = if mixed {
                indexed && w & (1 << 23) == 0
            } else {
                signed
            };
            let second_signed = if mixed { !first_signed } else { signed };
            let index = (w >> 10 & 2) | (w >> 21 & 1);
            pack(width / 32, 32, |i| {
                let mut sum = lane(dst, i, 32, false);
                let group = if indexed { index } else { i };
                for byte in 0..4 {
                    let x = lane(a, 4 * i + byte, 8, first_signed);
                    let y = lane(b, 4 * group + byte, 8, second_signed);
                    sum += x * y;
                }
                sum
            })
        } else {
            return Ok(None);
        };

        if sat.occurred {
            *self.regs.entry(FPSR).or_default() |= FPSR_QC;
        }
        Ok(Some(value))
    }
}
