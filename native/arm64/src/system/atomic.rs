//! ARMv8.1 LSE. There is one VP, and boot DMA is synchronous on the
//! dispatcher thread. No other observer can interleave these RAM accesses.
use super::{Access, Fault, Vp};
use anyhow::{Result, bail, ensure};
use guestmem::GuestMemory;

const fn cas(w: u32) -> bool {
    w & 0x3fa07c00 == 0x08a07c00
}

const fn casp(w: u32) -> bool {
    w & 0xbfa07c00 == 0x08207c00
}

pub(super) fn is_atomic(w: u32) -> bool {
    cas(w) || casp(w) || w & 0x3f200c00 == 0x38200000
}

fn update(op: u32, x: u64, y: u64, mask: u64) -> Result<u64> {
    let sign = (mask >> 1) + 1;
    let value = match op {
        0 => x.wrapping_add(y),
        1 => x & !y,
        2 => x ^ y,
        3 => x | y,
        4 => (x ^ sign).max(y ^ sign) ^ sign,
        5 => (x ^ sign).min(y ^ sign) ^ sign,
        6 => x.max(y),
        7 => x.min(y),
        8 => y,
        _ => bail!("unsupported atomic operation {op}"),
    };
    Ok(value & mask)
}

impl Vp {
    pub(super) fn atomic(&mut self, w: u32, ram: &GuestMemory) -> Result<bool> {
        let va = self.frame.x[(w >> 5 & 31) as usize];
        let src = w >> 16 & 31;
        let dst = w & 31;
        let pair = casp(w);
        ensure!(!pair || (src | dst) & 1 == 0, "odd CASP register");
        let width = if pair {
            4usize << (w >> 30 & 1)
        } else {
            1usize << (w >> 30)
        };
        let bytes = if pair { width * 2 } else { width };
        let mask = u64::MAX >> (64 - 8 * width);
        let ldapr = w & 0x3ffffc00 == 0x38bfc000;
        let access = if ldapr { Access::Read } else { Access::Write };
        if va & (bytes as u64 - 1) != 0 {
            self.abort(Fault {
                va,
                access,
                status: 0x21,
            })?;
            return Ok(false);
        }

        // Natural alignment guarantees a single translation for both halves.
        let pa = match self.mmu.walk(ram, va, self.user(), access) {
            Ok(pa) => pa,
            Err(fault) => {
                self.abort(fault)?;
                return Ok(false);
            }
        };
        let Some(offset) = self.mmu.board.ram(pa, bytes) else {
            self.abort(Fault::external(va, access))?;
            return Ok(false);
        };
        // The same store table is cleared on LDXR and when RAM becomes
        // executable. Never populate it while a reservation is live.
        if self.exclusive.is_none() && !pair {
            self.cache.fill_data(&self.mmu, va, pa, access);
        }
        let mut data = [0; 16];
        ram.read_at(offset, &mut data[..bytes])?;
        let old = u128::from_le_bytes(data);
        let operand = |reg| {
            let first = u128::from(self.read(reg) & mask);
            if pair {
                first | u128::from(self.read(reg + 1) & mask) << (8 * width)
            } else {
                first
            }
        };

        let (reg, new) = if ldapr {
            (dst, None)
        } else if pair || cas(w) {
            (src, (old == operand(src)).then(|| operand(dst)))
        } else {
            let source = self.read(src) & mask;
            let value = update(w >> 12 & 15, old as u64, source, mask)?;
            (dst, Some(u128::from(value)))
        };
        if let Some(new) = new {
            self.invalidations += u64::from(self.cache.written(pa));
            self.exclusive = None;
            ram.write_at(offset, &new.to_le_bytes()[..bytes])?;
        }
        self.write(reg, old as u64 & mask);
        if pair {
            self.write(reg + 1, (old >> (width * 8)) as u64);
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::BASE;

    #[test]
    fn arithmetic_and_comparisons() {
        for (i, want) in [0x7f, 0x7f, 0x7f, 0xff, 0xff, 0x80, 0xff, 0x80, 0x80]
            .into_iter()
            .enumerate()
        {
            assert_eq!(update(i as u32, 0xff, 0x80, 255).unwrap(), want);
        }
    }

    #[test]
    fn ldapr_reads_without_updating_memory() {
        let mut vp = Vp::for_test(BASE, 0);
        let ram = GuestMemory::allocate(4096);
        ram.write_at(0, &0x1234567887654321u64.to_le_bytes())
            .unwrap();
        vp.frame.x[4] = BASE;
        let ldapr = 0xb8bfc081; // ldapr w1, [x4]
        assert!(is_atomic(ldapr));
        assert!(vp.atomic(ldapr, &ram).unwrap());
        assert_eq!(vp.frame.x[1], 0x87654321);
        assert_eq!(ram.read_plain::<u64>(0).unwrap(), 0x1234567887654321);
    }

    #[test]
    fn compare_pair_success_and_failure() {
        let mut vp = Vp::for_test(BASE, 0);
        let ram = GuestMemory::allocate(4096);
        vp.frame.x[4] = BASE;
        vp.frame.x[2] = 17;
        vp.frame.x[3] = 23;
        let casp = 0x48207c82; // casp x0, x1, x2, x3, [x4]
        assert!(is_atomic(casp));
        assert!(vp.atomic(casp, &ram).unwrap());
        assert_eq!(ram.read_plain::<u64>(8).unwrap(), 23);
        vp.frame.x[2] = 99;
        vp.atomic(casp, &ram).unwrap();
        assert_eq!(&vp.frame.x[..2], &[17, 23]);
        assert_eq!(ram.read_plain::<u64>(0).unwrap(), 17);
    }
}
