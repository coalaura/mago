//! Less frequent scalar operations that exit the code generator.
use super::Vp;
use anyhow::{Result, bail};

pub(super) fn condition([negative, zero, carry, overflow]: [u8; 4], cond: u32) -> bool {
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
            // CRC32[BHWX] / CRC32C[BHWX] update the raw accumulator.
            // Only the X form takes a 64-bit source. Wd always zero-extends.
            _ if w & 0x7fe0e000 == 0x1ac04000 && wide == (w >> 10 & 3 == 3) => {
                let polynomial = if w & 0x1000 == 0 {
                    0xedb8_8320
                } else {
                    0x82f6_3b78
                };
                let mut crc = a as u32;
                let byte_count = 1usize << (w >> 10 & 3);

                for byte in &b.to_le_bytes()[..byte_count] {
                    crc ^= u32::from(*byte);
                    for _ in 0..8 {
                        crc = (crc >> 1) ^ (polynomial & 0u32.wrapping_sub(crc & 1));
                    }
                }

                u64::from(crc)
            }
            0x1ac00800 => a.checked_div(b).unwrap_or(0),
            0x1ac00c00 => {
                if b == 0 {
                    0
                } else {
                    signed(a).wrapping_div(signed(b)) as u64
                }
            }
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
            _ if w & 0x3fe00410 == 0x3a400000 => {
                // CCMP / CCMN
                if !condition(self.frame.nzcv, w >> 12 & 15) {
                    self.frame.nzcv = std::array::from_fn(|i| (w >> (3 - i) & 1) as u8);
                    return Ok(());
                }

                let sub = w >> 30 & 1 != 0;
                let rhs = if w & 0x800 != 0 { rm as u64 } else { b };
                let rhs = if sub { rhs ^ mask } else { rhs };
                let sum = a as u128 + rhs as u128 + sub as u128;
                let result = sum as u64 & mask;
                let sign = 1 << (width - 1);
                self.frame.nzcv = [
                    (result & sign != 0) as u8,
                    (result == 0) as u8,
                    (sum >> width) as u8,
                    (!(a ^ rhs) & (a ^ result) & sign != 0) as u8,
                ];
                return Ok(());
            }
            _ => bail!("unsupported A64 instruction {w:#010x}"),
        };

        self.write(rd, result & mask);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::BASE;

    #[test]
    fn crc_accumulator_widths() {
        let mut vp = Vp::for_test(BASE, 0);

        for (opcode, expected) in [(0x1ac24020, 0xcbf4_3926u32), (0x1ac25020, 0xe306_9283)] {
            for size in 0..4 {
                let wide_bit = if size == 3 { 1 << 31 } else { 0 };
                let instruction = opcode | (size << 10) | wide_bit;
                vp.frame.x[1] = u64::MAX;

                for chunk in b"123456789".chunks(1 << size) {
                    let mut input = [0xff; 8];
                    input[..chunk.len()].copy_from_slice(chunk);
                    vp.frame.x[2] = u64::from_le_bytes(input);

                    let word = if chunk.len() == 1 {
                        opcode
                    } else {
                        instruction
                    };
                    vp.scalar(word).unwrap();
                    assert!(vp.frame.x[0] <= u32::MAX as u64);
                    vp.frame.x[1] = vp.frame.x[0];
                }

                assert_eq!(!(vp.frame.x[0] as u32), expected);
                assert!(vp.scalar(instruction ^ (1 << 31)).is_err());
            }
        }
    }
}
