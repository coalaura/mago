//! MMIO used by the headless VirtualMac2,1 restore environment.
//! No host PCI devices, displays or input pins are connected.
use super::super::{Vp, board::contains};
use super::engine::Engine;
use super::pci::{Bus, ECAM, PCI_SIZE};
use super::queue::Dma;
use anyhow::{Result, bail, ensure};
use guestmem::GuestMemory;
use std::time::SystemTime;

const MSI: u64 = 0x1fff_0000;
const RTC: u64 = 0x2005_0000;
const POWER: u8 = 1 << 3;
const GPIO_IRQ: u32 = 32 + 5;
const GPIO: u64 = 0x2006_0000;
const GPIO_ID_START: usize = 0xfe0;
const GPIO_ID_END: usize = 0xffc;
const PL061_ID: [u64; 8] = [0x61, 0x10, 0x04, 0x00, 0x0d, 0xf0, 0x05, 0xb1];
const GFX: u64 = 0x3020_0000;
const IOSFC: u64 = 0x3021_0000;
const AES: u64 = 0x3022_0000;
const AES_CONTROL: u64 = 0x3023_0000;
const AVP_RTC: u64 = 0x3024_0000;
const AES_IRQ: u32 = 32 + 0x12;

#[derive(Default)]
pub(super) struct Platform {
    clock: [u64; 8],
    rtc_offset: u32,
    rtc_load: u32,
    rtc_mask: u32,
    gpio: [u8; 9],
    power_pressed: bool,
    power_edge: bool,
    pub power_polled: bool,
    power_cleared: bool,
    surface: [u64; 5],
    requested_version: u32,
    fifo_requested: bool,
    efi: EfiDisplay,
    pub(super) pvg: Option<super::pvg::Display>,
    pub gfx_accesses: u64,
    pub surface_accesses: u64,
    pub aes: Engine,
    pub bus: Option<Bus>,
}

pub(in crate::system) fn handles(pa: u64, len: usize) -> bool {
    if !matches!(len, 1 | 2 | 4 | 8) || !pa.is_multiple_of(len as u64) {
        return false;
    }

    match pa & !0xffff {
        MSI | RTC | GPIO => pa & 0xffff < 0x1000,
        GFX | IOSFC | AES | AES_CONTROL | AVP_RTC => pa & 0xffff < 0x4000,
        _ => contains(ECAM, PCI_SIZE, pa, len),
    }
}

// Single unaccelerated EFI mode. These offsets follow the Apple PVG
// register layout documented in Orchard's reims-vgpu model/regs.rs.
// FB_START is one 64-bit register or a low word followed by FB_LENGTH.
const WIDTH: u32 = 1280;
const HEIGHT: u32 = 720;
#[derive(Default)]
struct EfiDisplay {
    base: u64,
    length: u32,
    stride: u32,
    depth: u32,
    display: u32,
    selected: u32,
    mode: u32,
    writes: u64,
}

impl EfiDisplay {
    fn access(&mut self, off: usize, size: usize, write: Option<u64>) -> u64 {
        if let Some(data) = write {
            self.writes = self.writes.saturating_add(1);
            let low = data as u32;
            match off {
                0x1200 => self.display = low,
                0x1208 => self.selected = low,
                0x1210 => {
                    self.base = if size == 8 {
                        data
                    } else {
                        (self.base & !0xffff_ffff) | u64::from(low)
                    }
                }
                0x1214 => self.length = low,
                0x1218 => self.depth = low,
                0x121c => self.mode = low,
                0x1228 => self.stride = low,
                _ => {}
            }
        }
        let word = match off {
            0x1200 => self.display,
            0x1204 | 0x122c | 0x1234 => 1,
            0x1208 => self.selected,
            0x120c if self.selected == 0 => WIDTH << 16 | HEIGHT,
            0x1210 => return self.base,
            0x1214 => self.length,
            0x1218 => self.depth,
            0x121c => self.mode,
            0x1224 => 64,
            0x1228 => self.stride,
            _ => 0,
        };
        u64::from(word)
    }
}

impl Vp {
    pub(in crate::system) fn platform_access(
        &mut self,
        ram: &GuestMemory,
        pa: u64,
        bytes: &mut [u8],
        load: bool,
    ) -> Result<()> {
        let dev = self.boot.target.apple()?;
        if pa >= ECAM
            && let Some(bus) = &mut dev.platform.bus
        {
            let mut dma = Dma {
                board: dev.board,
                ram,
                cache: &mut self.cache,
            };
            bus.access(&mut dma, &self.gic.dist, pa, bytes, load)?;
            self.frame.exclusive_size = 0;
            return Ok(());
        }
        if pa & !0xffff == AES {
            let engine = &mut dev.platform.aes;
            let was_high = engine.irq();
            engine.access(dev.board, ram, &mut self.cache, pa & 0xffff, bytes, load)?;
            let high = engine.irq();
            if high != was_high {
                self.gic.dist.set_spi_irq(AES_IRQ, high);
            }
            self.frame.exclusive_size = 0;
            return Ok(());
        }

        if matches!(pa & !0xffff, GFX | IOSFC)
            && let Some(display) = &mut dev.platform.pvg
        {
            ensure!(handles(pa, bytes.len()), "invalid PVG MMIO width");
            let gfx = pa & !0xffff == GFX;
            let off = pa & 0xffff;
            if gfx {
                dev.platform.gfx_accesses += 1;
            } else {
                dev.platform.surface_accesses += 1;
            }
            let mut word = [0u8; 8];
            word[..bytes.len()].copy_from_slice(bytes);
            let value = u64::from_le_bytes(word);
            if !load {
                if gfx && off == 0x1034 {
                    dev.platform.requested_version = value as u32;
                }
                if gfx && off == 0x1000 && value != 0 {
                    dev.platform.fifo_requested = true;
                }
                if !gfx && (0x1000..=0x1020).contains(&off) && off % 8 == 0 {
                    dev.platform.surface[((off - 0x1000) / 8) as usize] = value;
                }
            }
            if !gfx && !load && off == 0x1018 {
                display.mapper_publish(&self.frame.x, &self.mmu, bytes, &mut self.cache)?;
            } else {
                display.access(gfx, off, bytes, load, &mut self.cache)?;
            }
            if !load && (!gfx || matches!(off, 0x1000 | 0x1008 | 0x1020 | 0x1024 | 0x1028)) {
                display.service(&mut self.cache, &self.gic.dist, dev.capture.as_mut())?;
            }
            if dev.platform.gfx_accesses + dev.platform.surface_accesses <= 32 {
                eprintln!(
                    "VMApple | PVG MMIO gfx={gfx} offset={off:#x} read={load} negotiated={}",
                    display.negotiated
                );
            }
            // Mirror EFI writes so validated early scanout remains available
            // until the paravirtual display owns the console.
            if gfx && !load && (0x1200..=0x1234).contains(&off) {
                dev.platform
                    .efi
                    .access(off as usize, bytes.len(), Some(value));
            }
            self.frame.exclusive_size = 0;
        } else {
            dev.platform.access(pa, bytes, load)?;
        }
        if !load
            && pa & !0xffff == GFX
            && (0x1200..=0x1234).contains(&(pa & 0xffff))
            && let Some(capture) = &mut dev.capture
        {
            let e = &dev.platform.efi;
            let surface = (e.selected == 0 && e.display == 0 && e.mode != 0)
                .then_some((e.base, e.length, e.stride, e.depth));
            // The Reims device owns the advertised mode when enabled.
            let (width, height) = if dev.platform.pvg.is_some() {
                super::pvg::BOOT_SIZE
            } else {
                (WIDTH, HEIGHT)
            };
            capture.efi_display(dev.board, width, height, surface);
        }
        if pa & !0xffff == GPIO {
            self.gic
                .dist
                .set_spi_irq(GPIO_IRQ, dev.platform.power_irq());
        }

        Ok(())
    }
}

impl Platform {
    pub(super) fn report_display(&self) {
        if let Some(display) = &self.pvg {
            display.report();
        }
        eprintln!(
            "VMApple | PVG requested={} negotiated={} fifo_requested={} iosurface_ring={} efi_writes={}",
            self.requested_version,
            self.pvg.as_ref().map_or(0, |p| p.negotiated),
            self.fifo_requested,
            self.surface[0] != 0 && self.surface[1] != 0 && self.surface[2] != 0,
            self.efi.writes
        );
    }

    // VMApple PL061 input 3. GPIOIS, GPIOIBE, GPIOIEV and GPIOIE
    // determine level/edge, polarity and whether the interrupt is masked.
    fn power_raw(&self) -> bool {
        if self.gpio[0] & POWER != 0 {
            return false;
        }

        if self.gpio[1] & POWER != 0 {
            self.power_pressed == (self.gpio[3] & POWER != 0)
        } else {
            self.power_edge
        }
    }

    pub fn power_armed(&self) -> bool {
        self.gpio[0] & POWER == 0 && self.gpio[4] & POWER != 0
    }

    #[cfg(test)]
    pub fn enable_power_button(&mut self) {
        self.access(GPIO + 0x410, &mut [POWER], false).unwrap();
    }

    fn power_irq(&self) -> bool {
        self.gpio[4] & POWER != 0 && self.power_raw()
    }

    fn drive_power(&mut self, pressed: bool) {
        if self.gpio[0] & POWER == 0
            && self.power_pressed != pressed
            && self.gpio[1] & POWER == 0
            && (self.gpio[2] & POWER != 0 || pressed == (self.gpio[3] & POWER != 0))
        {
            self.power_edge = true;
        }

        self.power_pressed = pressed;
    }

    pub fn report_power(&self) {
        eprintln!(
            "VMApple | power key input={} armed={} polled_pressed={} edge_cleared={} level_sensitive={} both_edges={} active_high={}",
            self.gpio[0] & POWER == 0,
            self.power_armed(),
            self.power_polled,
            self.power_cleared,
            self.gpio[1] & POWER != 0,
            self.gpio[2] & POWER != 0,
            self.gpio[3] & POWER != 0
        );
    }

    pub fn power(&mut self, pressed: bool, dist: &virt_support_gic::Distributor) {
        self.drive_power(pressed);
        dist.set_spi_irq(GPIO_IRQ, self.power_irq());
        eprintln!(
            "VMApple | power key pressed={pressed} interrupt_enabled={} raw={} asserted={} gpio_irq={GPIO_IRQ}",
            self.gpio[4] & POWER != 0,
            self.power_raw(),
            self.power_irq()
        );
    }

    fn access(&mut self, pa: u64, bytes: &mut [u8], read: bool) -> Result<()> {
        ensure!(
            handles(pa, bytes.len()),
            "invalid VMApple register access at {pa:#x}"
        );
        // Unpopulated PCI functions read as all ones.
        if pa >= ECAM {
            if read {
                bytes.fill(0xff);
            }
            return Ok(());
        }
        let mut buf = [0; 8];
        buf[..bytes.len()].copy_from_slice(bytes);
        let data = u64::from_le_bytes(buf);
        match pa & !0xffff {
            GFX => self.gfx_accesses += 1,
            IOSFC => self.surface_accesses += 1,
            _ => {}
        }
        let off = (pa & 0xffff) as usize;
        if matches!(pa & !0xffff, GFX | IOSFC) && self.gfx_accesses + self.surface_accesses <= 32 {
            let kind = if pa & !0xffff == GFX {
                "gfx"
            } else {
                "iosurface"
            };
            eprintln!(
                "VMApple | display probe device={kind} offset={off:#x} bytes={} read={read}",
                bytes.len()
            );
        }
        let now = || {
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap_or_default()
        };
        let value = match (pa & !0xffff, off, bytes.len(), read) {
            // GIC MSI frame advertises SPIs 96..159. PCI functions use INTx.
            (MSI, 8, 4, true) => 0x8060_0040,
            // Always-on PL031. A guest clock set only adjusts this boot.
            (RTC, 0, 4, true) => (now().as_secs() as u32)
                .wrapping_add(self.rtc_offset)
                .into(),
            (RTC, 8, 4, false) => {
                self.rtc_load = data as u32;
                self.rtc_offset = self.rtc_load.wrapping_sub(now().as_secs() as u32);
                0
            }
            (RTC, 8, 4, true) => self.rtc_load.into(),
            (RTC, 12, 4, _) => 1,
            (RTC, 16, 4, _) => {
                if !read {
                    self.rtc_mask = data as u32 & 1;
                }
                self.rtc_mask.into()
            }
            (RTC, 20 | 24, 4, true) | (RTC, 28, 4, false) => 0,
            (RTC, 0xfe0..=0xffc, 4, true) => {
                [0x31, 0x10, 0x14, 0x00, 0x0d, 0xf0, 0x05, 0xb1][(off - 0xfe0) / 4]
            }
            (AVP_RTC, 0 | 4, 4, true) | (AVP_RTC, 0, 8, true) => {
                (now().as_micros() as u64) >> (8 * off)
            }
            (AVP_RTC, 0x18 | 0x20 | 0x38, 8, _) => {
                let reg = &mut self.clock[off / 8];
                if !read {
                    *reg = data;
                }
                *reg
            }
            (AVP_RTC, 0x40, 4, true) => 0xf001,
            (GPIO, GPIO_ID_START..=GPIO_ID_END, 1 | 4, true) if off.is_multiple_of(4) => {
                PL061_ID[(off - GPIO_ID_START) / 4]
            }
            (GPIO, 0..=0x3fc, 1 | 4, _) => {
                if read
                    && self.gpio[0] & POWER == 0
                    && self.power_pressed
                    && off & (4 * POWER as usize) != 0
                {
                    self.power_polled = true;
                    POWER.into()
                } else {
                    0
                }
            }
            (GPIO, 0x414, 1 | 4, true) => {
                if self.power_raw() {
                    POWER.into()
                } else {
                    0
                }
            }
            (GPIO, 0x418, 1 | 4, true) => {
                if self.power_irq() {
                    POWER.into()
                } else {
                    0
                }
            }
            (GPIO, 0x41c, 1 | 4, false) => {
                if data as u8 & POWER != 0 {
                    self.power_cleared |= self.power_edge;
                    self.power_edge = false;
                }
                0
            }
            (GPIO, 0x400..=0x420, 1 | 4, _) if off.is_multiple_of(4) => {
                let reg = &mut self.gpio[(off - 0x400) / 4];
                if !read && !matches!(off, 0x414 | 0x418 | 0x41c) {
                    *reg = data as u8;
                }
                (*reg).into()
            }
            (AES_CONTROL, 0, 4, _) => 0,
            // The EFI scanout is independent of accelerated FIFO support.
            // Never accept a command stream we cannot execute.
            (GFX, 0x1034, 4, _) => {
                if !read {
                    self.requested_version = data as u32;
                }
                0
            }
            (GFX, 0x1000..=0x1030, 4, _) => {
                if !read && off == 0x1000 && data != 0 {
                    self.fifo_requested = true;
                }
                0
            }
            (GFX, 0x1200..=0x1234, 4, _) | (GFX, 0x1210, 8, _) => {
                self.efi.access(off, bytes.len(), (!read).then_some(data))
            }
            (IOSFC, 0x1028, 8, true) => 0,
            (IOSFC, 0x1000..=0x1020, 8, _) => {
                let reg = &mut self.surface[(off - 0x1000) / 8];
                if !read {
                    *reg = data;
                }
                *reg
            }
            _ => bail!(
                "unsupported VMApple MMIO at {pa:#x} ({} bytes, read={read})",
                bytes.len()
            ),
        };
        if read {
            bytes.copy_from_slice(&value.to_le_bytes()[..bytes.len()]);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pl061_power_edge_mask_clear_and_level() {
        let mut platform = Platform::default();
        platform.access(GPIO + 0x40c, &mut [POWER], false).unwrap();
        platform.drive_power(true);
        assert!(platform.power_raw() && !platform.power_irq());
        let mut data = [0u8; 4];
        platform.access(GPIO + 0x20, &mut data, false).unwrap();
        assert!(!platform.power_polled);
        platform.access(GPIO + 0x20, &mut data, true).unwrap();
        assert!(platform.power_polled);
        assert_eq!(data[0], POWER);
        platform.access(GPIO + 0x418, &mut data, true).unwrap();
        assert_eq!(data[0], 0);

        platform.access(GPIO + 0x410, &mut [POWER], false).unwrap();
        assert!(platform.power_irq());

        platform.access(GPIO + 0x41c, &mut [POWER], false).unwrap();
        assert!(!platform.power_irq() && platform.power_cleared);

        platform.access(GPIO + 0x404, &mut [POWER], false).unwrap();
        assert!(platform.power_irq());

        platform.drive_power(false);
        assert!(!platform.power_irq());
    }

    #[test]
    fn efi_registers_keep_length_separate_and_decline_acceleration() {
        let mut p = Platform::default();
        p.access(GFX + 0x1210, &mut 0x1_8000_0000u64.to_le_bytes(), false)
            .unwrap();
        p.access(GFX + 0x1214, &mut (WIDTH * HEIGHT * 4).to_le_bytes(), false)
            .unwrap();
        let mut base = [0; 8];
        p.access(GFX + 0x1210, &mut base, true).unwrap();
        assert_eq!(u64::from_le_bytes(base), 0x1_8000_0000);
        let mut word = [0; 4];
        p.access(GFX + 0x120c, &mut word, true).unwrap();
        assert_eq!(u32::from_le_bytes(word), WIDTH << 16 | HEIGHT);
        p.access(GFX + 0x1034, &mut 62u32.to_le_bytes(), false)
            .unwrap();
        p.access(GFX + 0x1034, &mut word, true).unwrap();
        assert_eq!(word, [0; 4]);
        assert_eq!(p.requested_version, 62);
    }
    #[test]
    fn probe_windows_are_bounded_and_unpopulated() {
        let mut platform = Platform::default();
        let mut bytes = [0; 4];
        platform
            .access(ECAM + 0x0fff_fffc, &mut bytes, true)
            .unwrap();
        assert_eq!(bytes, [0xff; 4]);
        for addr in [
            ECAM + 0x2fff_0000,
            RTC + 1,
            RTC + 0x1000,
            GFX + 0x2000,
            u64::MAX,
        ] {
            assert!(platform.access(addr, &mut bytes, true).is_err());
        }

        platform
            .access(RTC + 8, &mut 123u32.to_le_bytes(), false)
            .unwrap();
        platform.access(RTC + 8, &mut bytes, true).unwrap();
        assert_eq!(u32::from_le_bytes(bytes), 123);
        assert!(platform.access(AVP_RTC + 0x40, &mut [0; 8], true).is_err());
    }
}
