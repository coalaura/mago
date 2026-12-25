//! Less frequent scalar operations that exit the code generator.
use super::Vp;
use anyhow::{Result, bail, ensure};

fn condition([negative, zero, carry, overflow]: [u8; 4], cond: u32) -> bool {
    let test = match cond >> 1 {
        0 => zero != 0,
        1 => carry != 0,
        2 => negative != 0,
        3 => overflow != 0,
        4 => carry != 0 && zero == 0,
        5 => negative == overflow,
        6 => negative == overflow && zero == 0,
        _ => return true,
    };
    test != (cond & 1 != 0)
}

impl Vp {
    pub(super) fn scalar(&mut self, w: u32) -> Result<()> {
        let wide = w >> 31 != 0;
        let width = if wide { 64 } else { 32 };
        let mask = u64::MAX >> (64 - width);
        let signed = |x: u64| if wide { x as i64 } else { x as i32 as i64 };
        let rd = w & 31;
        let a = self.read(w >> 5 & 31) & mask;
        let rm = w >> 16 & 31;
        let b = self.read(rm) & mask;
        let shift = b as u32 & (width - 1);
        let extra = self.read(w >> 10 & 31);
        let op = w & 0x7fe0fc00;

        let result = match op {
            0x5ac00000 if rm == 0 => a.reverse_bits() >> (64 - width),
            0x5ac00400 if rm == 0 => (a & 0xff00ff00ff00ff) << 8 | (a >> 8) & 0xff00ff00ff00ff,
            0x5ac00800 if rm == 0 => a.swap_bytes().rotate_left(32),
            0x5ac00c00 if rm == 0 && wide => a.swap_bytes(),
            0x5ac01000 if rm == 0 => u64::from(a.leading_zeros() - (64 - width)),
            0x5ac01400 if rm == 0 => {
                u64::from((signed(a) ^ signed(a) >> 63).leading_zeros() - (65 - width))
            }
            0x1ac00800 => a.checked_div(b).unwrap_or(0),
            0x1ac00c00 => {
                if b == 0 {
                    0
                } else {
                    signed(a).wrapping_div(signed(b)) as u64
                }
            }
            0x1ac02000 => a << shift,
            0x1ac02400 => a >> shift,
            0x1ac02800 => (signed(a) >> shift) as u64,
            0x1ac02c00 => {
                if wide {
                    a.rotate_right(shift)
                } else {
                    (a as u32).rotate_right(shift) as u64
                }
            }
            0x1bc07c00 if wide => ((a as u128 * b as u128) >> 64) as u64,
            0x1b407c00 if wide => ((a as i64 as i128 * b as i64 as i128) >> 64) as u64,
            _ if wide && matches!(w & 0x7fe00000, 0x1ba00000 | 0x1b200000) => {
                let extend = |x: u64| {
                    if w & 0x800000 != 0 {
                        x as u32 as u64
                    } else {
                        x as i32 as u64
                    }
                };
                let product = extend(a).wrapping_mul(extend(b));
                if w & 0x8000 != 0 {
                    extra.wrapping_sub(product)
                } else {
                    extra.wrapping_add(product)
                }
            }
            _ if w & 0x7f800000 == 0x33000000 => {
                let immr = w >> 16 & 63;
                let imms = w >> 10 & 63;
                ensure!(
                    immr < width && imms < width && (w >> 22 & 1 != 0) == wide,
                    "invalid BFM"
                );

                let (right, left, bits) = if immr <= imms {
                    (immr, 0, imms - immr + 1)
                } else {
                    (0, width - immr, imms + 1)
                };
                let field = (u64::MAX >> (64 - bits)) << left;
                self.read(rd) & !field | ((a >> right) << left) & field
            }
            _ if w & 0x7fa00000 == 0x13800000 => {
                let shift = w >> 10 & 63;
                ensure!(shift < width && (w >> 22 & 1 != 0) == wide, "invalid EXTR");
                if shift == 0 {
                    b
                } else {
                    (a << (width - shift)) | (b >> shift)
                }
            }
            _ if w & 0x3fe00410 == 0x3a400000 || w & 0x1fe0fc00 == 0x1a000000 => {
                // CCMP/CCMN and ADC/SBC use the same add-with-carry rules.
                let compare = w & 0x400000 != 0;
                if compare && !condition(self.frame.nzcv, w >> 12 & 15) {
                    self.frame.nzcv = std::array::from_fn(|i| (w >> (3 - i) & 1) as u8);
                    return Ok(());
                }

                let sub = w >> 30 & 1 != 0;
                let rhs = if compare && w & 0x800 != 0 {
                    rm as u64
                } else {
                    b
                };
                let rhs = if sub { rhs ^ mask } else { rhs };
                let carry = if compare {
                    sub as u8
                } else {
                    self.frame.nzcv[2]
                };
                let sum = a as u128 + rhs as u128 + carry as u128;
                let result = sum as u64 & mask;

                if w & 0x20000000 != 0 {
                    let sign = 1 << (width - 1);
                    self.frame.nzcv = [
                        (result & sign != 0) as u8,
                        (result == 0) as u8,
                        (sum >> width) as u8,
                        (!(a ^ rhs) & (a ^ result) & sign != 0) as u8,
                    ];
                }

                if compare {
                    return Ok(());
                }
                result
            }
            _ => bail!("unsupported A64 instruction {w:#010x}"),
        };

        self.write(rd, result & mask);
        Ok(())
    }
}
