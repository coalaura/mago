//! CPU-visible addresses. The OpenVMM allocation packs RAM followed by
//! ROM and config. MMIO and gaps have no direct host mapping.
use super::{Access, BASE, GICD, GICR, SIZE};

pub const RESET: u64 = 0x0010_0000;
pub const ROM_SIZE: usize = 1 << 20;
pub const CFG: u64 = 0x0040_0000;
// The last 8 bytes of the configuration window also receive XNU requests.
pub const CFG_SIZE: usize = 1 << 20;
pub const PANIC: u64 = 0x2007_0000;
pub const CTRR: u64 = 0x3026_0000;
const CTRR_SIZE: usize = 1 << 16;
pub const BDIF: u64 = 0x3000_0000;
const BDIF_SIZE: usize = 2 << 20;

#[derive(Clone, Copy)]
pub struct Board {
    pub base: u64,
    pub size: usize,
    pub gicd: u64,
    pub gicr: u64,
    pub uart: u64,
    pub apple: bool,
}

impl Default for Board {
    fn default() -> Self {
        Self {
            base: BASE,
            size: SIZE,
            gicd: GICD,
            gicr: GICR,
            uart: crate::UART,
            apple: false,
        }
    }
}

pub fn contains(start: u64, size: usize, pa: u64, len: usize) -> bool {
    len <= size && pa.wrapping_sub(start) <= (size - len) as u64
}

impl Board {
    pub fn apple(size: usize) -> Self {
        Self {
            base: 0x7000_0000,
            size,
            gicd: 0x1000_0000,
            gicr: 0x1001_0000,
            uart: 0x2001_0000,
            apple: true,
        }
    }

    pub fn allocation(self) -> usize {
        self.size + if self.apple { ROM_SIZE + CFG_SIZE } else { 0 }
    }

    pub fn ram(self, pa: u64, len: usize) -> Option<u64> {
        contains(self.base, self.size, pa, len).then(|| pa - self.base)
    }

    pub fn config(self, pa: u64, len: usize) -> bool {
        self.apple && contains(CFG, CFG_SIZE, pa, len)
    }

    pub fn ctrr(self, pa: u64, len: usize) -> bool {
        self.apple && contains(CTRR, CTRR_SIZE, pa, len)
    }

    pub fn bdif(self, pa: u64, len: usize) -> bool {
        self.apple && contains(BDIF, BDIF_SIZE, pa, len)
    }

    pub fn offset(self, pa: u64, len: usize, access: Access) -> Option<u64> {
        if let Some(offset) = self.ram(pa, len) {
            return Some(offset);
        }
        if self.apple && access != Access::Write && contains(RESET, ROM_SIZE, pa, len) {
            return Some(self.size as u64 + (pa - RESET));
        }
        if access != Access::Fetch && self.config(pa, len) {
            return Some((self.size + ROM_SIZE) as u64 + (pa - CFG));
        }
        None
    }
}
