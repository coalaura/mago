//! VMApple v2. The firmware probe stops after scanning AUX and USB.
//! The separate restore path starts XNU directly with an in-memory root.
mod block;
mod capture;
mod dfu;
mod engine;
mod input;
mod net;
mod pci;
pub(super) mod platform;
mod pvg;
mod queue;
mod usb;
mod xnu;

use super::{
    Board, Boot, Cache, PAGE, Target, Vp,
    board::{BDIF, RESET, ROM_SIZE},
    mmu::Mmu,
};
use crate::Report;
use anyhow::{Context, Result, bail, ensure};
use guestmem::GuestMemory;
use sparse_mmap::alloc::{Allocation, SharedMem};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use virt_support_gic::Distributor;

pub use net::check_network;
pub use pvg::check_pvg;
pub(super) use xnu::{RestoreWatch, booted, waiting_for_host};
pub use xnu::{cold_boot, xnu};

pub(super) const PROBE_TIMEOUT: Duration = Duration::from_secs(90);
pub(super) const LLB_ENTRY: u64 = 0x7004_8000;
const RAM: usize = 4 << 30;
const AUX_SIZE: u64 = 32 << 20;
const ROOT_SIZE: u64 = 64 << 30;
const DISKS: [(&str, u64); 2] = [("root.img", ROOT_SIZE), ("aux.img", AUX_SIZE)];
const BDIF_USB_INDEX: usize = 16;
const BDIF_USB_STATUS: u64 = BDIF + ((BDIF_USB_INDEX as u64) << 16);
const BDIF_READ: u32 = 0x30001;
const BDIF_WRITE: u32 = 0x10001;
const SECTOR_SIZE: u64 = 512;
const MAX_REQUEST: usize = 8 << 20;
const MAX_PAC_CONTEXTS: usize = 16_384;
const REGION: &str = "D/A";
const MODEL_NUMBER: &str = "VM0001";
const POWER_PRESS: Duration = Duration::from_millis(150);
const SHUTDOWN_GRACE: Duration = Duration::from_secs(20);
const MASKED_TRIAL_GRACE: Duration = Duration::from_secs(2);
const AUX_NVRAM_OFFSET: u64 = 10 << 20;
const CHRP_BANK_BYTES: usize = 512 << 10;
const CHRP_COMMON_END: usize = 384 << 10;

enum Probe {
    Storage,
    Dfu,
    Llb,
}

#[derive(Default)]
pub(super) struct IoProfile {
    pub(super) queue_time: [Duration; 4],
    pub(super) usb_time: Duration,
    pub(super) disk_time: Duration,
    pub(super) root_bytes: u64,
}

// Counts firmware BDIF traffic only.
#[derive(Default)]
struct BootTrace {
    reads: [u64; DISKS.len()],
    writes: [u64; DISKS.len()],
    usb_queries: u64,
    exceptions: u64,
    verified: u64,
    services: [(u64, u16); 8],
    calls: usize,
    pc: u64,
}

impl BootTrace {
    fn summary(&self) -> String {
        format!(
            "BDIF AUX reads={} writes={}, root reads={} writes={}, USB status queries={}, DMA verified={} bytes",
            self.reads[1],
            self.writes[1],
            self.reads[0],
            self.writes[0],
            self.usb_queries,
            self.verified
        )
    }

    fn transfer(&mut self, index: usize, write: bool) -> u64 {
        let number = self.reads.iter().sum::<u64>() + self.writes.iter().sum::<u64>() + 1;
        if write {
            self.writes[index] += 1;
        } else {
            self.reads[index] += 1;
        }
        number
    }
}

// A reset is the only recoverable termination. Keep it typed through
// anyhow context so that a fault or a failed flush cannot trigger a retry.
#[derive(Debug, PartialEq, Eq)]
struct DiskReset {
    pc: u64,
    activity: [(u64, u64); 2],
    summary: String,
}

struct BootRange {
    name: &'static str,
    start: u64,
    end: u64,
}

impl std::fmt::Display for DiskReset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "guest requested PSCI SYSTEM_RESET at {:#x} ({}, AUX/root reads and bytes written {:?})",
            self.pc, self.summary, self.activity
        )
    }
}

impl std::error::Error for DiskReset {}

pub(super) struct Devices {
    pub board: Board,
    platform: platform::Platform,
    identity: u64,
    disks: [Option<File>; DISKS.len()],
    buffer: Vec<u8>,
    verbose: bool,
    pub(super) restore_waiting: Arc<AtomicBool>,
    pub(super) watch: Option<RestoreWatch>,
    pub(super) install: bool,
    pub(super) disk_boot: bool,
    pub(super) trial: bool,
    boot_ranges: Vec<BootRange>,
    pub(super) xnu_userspace: bool,
    capture: Option<capture::Capture>,
    stop: Arc<AtomicBool>,
    shutdown_grace: Duration,
    power_press: Duration,
    power_keyboard_pulse: bool,
    shutdown_started: Option<Instant>,
    power_pressed_at: Option<Instant>,
    power_released: bool,
    power_armed_pulse: bool,
    pub(super) host_stop: bool,
    pub(super) reference_boot: bool,
    pub(super) user_calls: u64,
    pub(super) config_read: bool,
    reads: u64,
    trace: BootTrace,
    pub(super) test: bool,
    pac_ids: [u64; 2],
    contexts: BTreeMap<(u32, u64), [u64; 4]>,
    user_keys: Option<[u64; 4]>,
    borrowed_keys: Option<[u64; 4]>,
    pub(super) verify_llb: bool,
    usb_probe: bool,
    dfu: Option<dfu::Dfu>,
}

impl Vp {
    // VMApple CPU calls from osfmk/arm64/hv_hvc.h. Keys live for this boot.
    pub(super) fn apple_hvc(&mut self, call: u32) -> Result<()> {
        match call {
            0xc1000000 => self.cache.invalidate_pointers(),
            0xc1000002 | 0xc1000004 | 0xc1000005 => self.cache.invalidate_bank(false),
            _ => {}
        }

        let dev = self.boot.target.apple()?;
        match call {
            0xc1000000 => {
                let random = || {
                    getrandom::u64()
                        .map_err(|err| anyhow::anyhow!("VMApple PAC initialization: {err}"))
                };
                for id in [0xc108, 0xc10a, 0xc110, 0xc112, 0xc118] {
                    self.regs.insert(id, random()?);
                    self.regs.insert(id + 1, random()?);
                }
                dev.pac_ids = [random()?, random()?];
                dev.contexts.clear();
                dev.contexts.insert(
                    (3, dev.pac_ids[0]),
                    [
                        self.regs[&0xc10a],
                        self.regs[&0xc10b],
                        self.regs[&0xc112],
                        self.regs[&0xc113],
                    ],
                );
                dev.user_keys = Some(dev.keys(4, dev.pac_ids[1])?);
                dev.borrowed_keys = None;
            }
            0xc1000001 => self.frame.x[2..4].copy_from_slice(&dev.pac_ids),
            0xc1000002 | 0xc1000003 => {
                let (group, reg) = if call == 0xc1000002 {
                    (2, 0xc108)
                } else {
                    (3, 0xc10a)
                };
                let keys = dev.keys(group, self.frame.x[1])?;
                self.regs.insert(reg, keys[0]);
                self.regs.insert(reg + 1, keys[1]);
                self.regs.insert(reg + 8, keys[2]);
                self.regs.insert(reg + 9, keys[3]);
                if group == 3 {
                    self.cache.select_b_context(self.frame.x[1]);
                }
            }
            0xc1000004 => dev.user_keys = Some(dev.keys(4, self.frame.x[1])?),
            0xc1000005 => {
                dev.borrowed_keys = if self.frame.x[1] == 0 {
                    None
                } else {
                    Some(dev.keys(4, self.frame.x[2])?)
                };
            }
            0xc1000006 => {
                let keys = dev.keys(6, self.frame.x[1])?;
                self.regs.insert(0xc118, keys[0]);
                self.regs.insert(0xc119, keys[1]);
            }
            0xc10000f0 => {} // NOP
            _ => unreachable!(),
        }
        self.frame.x[0] = 0;
        Ok(())
    }
}

// Guest DMA may modify pages that already have translations. Invalidate
// every affected physical page before the next dispatch.
fn store(ram: &GuestMemory, cache: &mut Cache, dst: u64, offset: u64, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    for page in dst / PAGE..=(dst + bytes.len() as u64 - 1) / PAGE {
        cache.written(page * PAGE);
    }
    ram.write_at(offset, bytes)?;
    Ok(())
}

// A local VM identity. Both the configuration device and the direct
// kernel handoff must describe the same machine across restore boots.
fn serial_number(id: u64) -> String {
    format!("VM{:010X}", id & 0xffffffffff)
}

impl Devices {
    pub(super) fn mmio_name(&self, pa: u64) -> &'static str {
        self.platform
            .bus
            .as_ref()
            .and_then(|bus| bus.notify_name(pa))
            .unwrap_or("MMIO")
    }

    pub(super) fn io_profile(&self) -> IoProfile {
        self.platform
            .bus
            .as_ref()
            .map(pci::Bus::profile)
            .unwrap_or_default()
    }

    pub(super) fn observe_video(&mut self, ram: &GuestMemory, x0: u64, mmu: Option<&Mmu>) {
        if let Some(capture) = &mut self.capture {
            capture.observe(self.board, ram, x0, self.xnu_userspace, mmu);
        }
    }
    pub(super) fn observe_kernel_entry(&mut self, ram: &GuestMemory, mmu: &Mmu, registers: &[u64]) {
        if let Some(capture) = &mut self.capture {
            capture.kernel_entry(ram, mmu, registers);
        }
    }

    pub(super) fn sample_restore(&mut self, ram: &GuestMemory, finish: bool) {
        if let Some(capture) = &mut self.capture {
            capture.sample(ram, finish);
            if finish {
                eprintln!(
                    "VMApple | restore framebuffer summary pngs={}",
                    capture.count()
                );
            }
        }
    }

    pub(super) fn finish_diagnostics(&mut self, ram: &GuestMemory) {
        self.platform.report_display();
        if let Some(capture) = &mut self.capture {
            capture.sample(ram, true);
            eprintln!(
                "VMApple | framebuffer summary pngs={} gfx_accesses={} iosurface_accesses={} display_backend={} pvg_painted={}",
                capture.count(),
                self.platform.gfx_accesses,
                self.platform.surface_accesses,
                capture.backend(),
                self.platform.pvg.as_ref().map_or(0, |p| p.scans)
            );
        }
        if self.shutdown_requested() {
            self.platform.report_power();
        }
        if let Some(bus) = &mut self.platform.bus {
            let [(aux_reads, aux_written), (root_reads, root_written)] = bus.disk_activity();
            eprintln!(
                "VMApple | shutdown requested={} host_stop={} grace_elapsed_ms={} trial={} AUX_reads={aux_reads} AUX_written_bytes={aux_written} root_reads={root_reads} root_written_bytes={root_written}",
                self.stop.load(Ordering::Acquire),
                self.host_stop,
                self.shutdown_started
                    .map_or(0, |time| time.elapsed().as_millis()),
                self.trial
            );
            report_final_nvram(bus);
        }
        self.net_report();
    }

    pub(super) fn has_scanout(&self) -> bool {
        self.platform.pvg.as_ref().is_some_and(|p| p.scans != 0)
    }

    pub(super) fn display_totals(&self) -> [u64; 4] {
        let (compared, identical) = self
            .capture
            .as_ref()
            .map_or((0, 0), |c| (c.compared, c.identical));
        let (painted, service_us) = self
            .platform
            .pvg
            .as_ref()
            .map_or((0, 0), |p| (p.scans, p.service_us()));
        [painted, compared, identical, service_us]
    }

    pub(super) fn net_report(&self) {
        if let Some(bus) = &self.platform.bus {
            bus.report_net();
        }
    }

    pub(super) fn shutdown_requested(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    pub(super) fn pace_tcp(&self) -> bool {
        self.platform.bus.as_ref().is_some_and(pci::Bus::pace_tcp)
    }

    fn update_power_pulse(&mut self, dist: &Distributor, armed: bool, expired: bool) -> bool {
        let keyboard = self
            .platform
            .bus
            .as_ref()
            .is_some_and(pci::Bus::keyboard_ready);
        // A masked pin can still be polled through GPIODATA. If the
        // driver arms the pin later, give it one complete additional
        // pulse. Never force the interrupt past GPIOIE.
        if let Some(press) = self.power_pressed_at
            && !self.power_released
        {
            if expired || press.elapsed() >= self.power_press {
                self.platform.power(false, dist);
                if let Some(bus) = &mut self.platform.bus {
                    bus.power_key(false);
                }
                self.power_released = true;
                return true;
            }
        } else if !expired
            && (self.power_pressed_at.is_none()
                || armed && !self.power_armed_pulse
                || keyboard && !self.power_keyboard_pulse)
        {
            self.platform.power(true, dist);
            if let Some(bus) = &mut self.platform.bus {
                bus.power_key(true);
            }
            self.power_pressed_at = Some(Instant::now());
            self.power_armed_pulse |= armed;
            self.power_keyboard_pulse |= keyboard;
            eprintln!("VMApple | shutdown pulse gpio_armed={armed} keyboard_ready={keyboard}");
            self.power_released = false;
            return true;
        }
        false
    }

    pub(super) fn service_boot(
        &mut self,
        ram: &GuestMemory,
        cache: &mut Cache,
        dist: &virt_support_gic::Distributor,
    ) -> Result<bool> {
        let transition = if self.shutdown_requested() {
            let armed = self.platform.power_armed();
            let start = *self.shutdown_started.get_or_insert_with(|| {
                eprintln!(
                    "VMApple | shutdown request received, power key armed={armed} pulse={}ms grace={}ms",
                    self.power_press.as_millis(),
                    self.shutdown_grace.as_millis()
                );
                Instant::now()
            });
            let expired = start.elapsed() >= self.shutdown_grace;
            let transition = self.update_power_pulse(dist, armed, expired);

            // Only a disposable trial may shorten the grace for a masked GPIO.
            let pulse_sent = self.power_pressed_at.is_some();
            let masked_trial = self.trial
                && !self
                    .platform
                    .bus
                    .as_ref()
                    .is_some_and(pci::Bus::keyboard_ready)
                && !armed
                && !self.power_armed_pulse
                && !self.platform.power_polled
                && self.power_released
                && start.elapsed() >= MASKED_TRIAL_GRACE;
            if expired || masked_trial {
                eprintln!(
                    "VMApple | shutdown grace ended armed={armed} pulse_sent={pulse_sent} masked_trial={masked_trial}"
                );
                self.host_stop = true;
                return Ok(false);
            }
            transition
        } else {
            false
        };

        let transition = if let Some(display) = &mut self.platform.pvg {
            display.service(cache, dist, self.capture.as_mut())? || transition
        } else {
            transition
        };
        if let Some(capture) = &mut self.capture {
            capture.sample(ram, false);
        }

        let Some(bus) = &mut self.platform.bus else {
            return Ok(transition);
        };
        let mut dma = queue::Dma {
            board: self.board,
            ram,
            cache,
        };
        Ok(bus.poll_net(&mut dma, dist)? || transition)
    }

    pub(super) fn mux_active(&self) -> bool {
        self.platform.bus.as_ref().is_some_and(pci::Bus::mux_active)
    }

    pub(super) fn proxy_pending(&self) -> bool {
        self.platform
            .bus
            .as_ref()
            .is_some_and(pci::Bus::waiting_on_host)
    }

    pub(super) fn service_restore(
        &mut self,
        ram: &GuestMemory,
        cache: &mut Cache,
        dist: &virt_support_gic::Distributor,
    ) -> Result<bool> {
        let mut dma = queue::Dma {
            board: self.board,
            ram,
            cache,
        };
        self.platform
            .bus
            .as_mut()
            .context("missing PCI bus")?
            .poll_restore(&mut dma, dist)
    }

    pub(super) fn finish_storage(&self) -> Result<()> {
        let bus = self.platform.bus.as_ref();
        if self.disk_boot {
            return bus.context("missing boot storage")?.flush();
        }
        bus.context("missing VMApple storage")?.finish()
    }

    fn keys(&mut self, group: u32, id: u64) -> Result<[u64; 4]> {
        if let Some(keys) = self.contexts.get(&(group, id)) {
            return Ok(*keys);
        }
        ensure!(
            self.contexts.len() < MAX_PAC_CONTEXTS,
            "VMApple PAC context limit reached"
        );
        let mut keys = [0; 4];
        for word in &mut keys {
            *word = getrandom::u64().map_err(|e| anyhow::anyhow!("VMApple PAC context: {e}"))?;
        }
        self.contexts.insert((group, id), keys);
        Ok(keys)
    }

    pub(super) fn diversifier(&self, user: bool) -> Option<[u64; 4]> {
        if user {
            self.user_keys
        } else {
            self.borrowed_keys
        }
    }

    pub(super) fn new(size: usize, identity: u64, verbose: bool) -> Self {
        Self {
            board: Board::apple(size),
            platform: Default::default(),
            identity,
            disks: [None, None],
            buffer: Vec::new(),
            verbose,
            restore_waiting: Arc::default(),
            watch: None,
            install: false,
            disk_boot: false,
            trial: false,
            boot_ranges: Vec::new(),
            xnu_userspace: false,
            capture: None,
            stop: Arc::default(),
            shutdown_grace: SHUTDOWN_GRACE,
            power_press: POWER_PRESS,
            power_keyboard_pulse: false,
            shutdown_started: None,
            power_pressed_at: None,
            power_released: false,
            power_armed_pulse: false,
            host_stop: false,
            reference_boot: false,
            user_calls: 0,
            config_read: false,
            reads: 0,
            trace: BootTrace::default(),
            test: false,
            pac_ids: [0; 2],
            contexts: BTreeMap::new(),
            user_keys: None,
            borrowed_keys: None,
            verify_llb: false,
            usb_probe: false,
            dfu: None,
        }
    }

    fn start(self, rom: &[u8]) -> Result<Report> {
        let ram = self.memory(rom)?;
        let verbose = self.verbose;
        super::boot(
            ram,
            Boot {
                target: Target::Apple(Box::new(self)),
                pc: RESET,
                arg: 0,
                verbose,
            },
        )
    }

    fn memory(&self, rom: &[u8]) -> Result<GuestMemory> {
        ensure!(
            (4..=ROM_SIZE).contains(&rom.len()) && rom.len().is_multiple_of(4),
            "expected a raw ARM64 firmware image (4 bytes to 1 MiB)"
        );
        let ram = self.allocate()?;
        ram.write_at(self.board.size as u64, rom)?;
        Ok(ram)
    }

    fn allocate(&self) -> Result<GuestMemory> {
        let alloc = Allocation::new(self.board.allocation()).context("allocate VMApple memory")?;
        let ram = GuestMemory::new("VMApple", SharedMem::new(alloc));
        let mut cfg = [0u8; 0x600];
        // VMApple v2. One CPU with affinity 0, normal boot, fresh boot seed.
        // 128 u32 affinity entries at 0x100 precede 512 bytes of scratch RAM.
        for (offset, value) in [
            (0, 2u32),
            (4, 1),
            (8, 1),
            (12, 1),
            (16, 32),
            (44, 1),
            (48, 1),
            (0x580, 1),
        ] {
            cfg[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        }
        if self.dfu.is_some() {
            cfg[40] = 1;
            cfg[52] = 1;
        }
        cfg[24..32].copy_from_slice(&self.identity.to_le_bytes());
        cfg[32..40].copy_from_slice(&(self.board.size as u64).to_le_bytes());
        getrandom::fill(&mut cfg[56..60]).map_err(|e| anyhow::anyhow!("VMApple seed: {e}"))?;
        let serial = serial_number(self.identity);
        for (offset, value) in [
            (0x500, serial.as_str()),
            (0x520, REGION),
            (0x540, MODEL_NUMBER),
            (0x584, "Apple M1 (Virtual)"),
        ] {
            cfg[offset..offset + value.len()].copy_from_slice(value.as_bytes());
        }
        ram.write_at((self.board.size + ROM_SIZE) as u64, &cfg)?;
        Ok(ram)
    }

    pub fn record_config_read(&mut self, pa: u64) {
        if !self.config_read && self.verbose {
            eprintln!("VMApple | configuration read at {pa:#x}");
        }
        self.config_read = true;
    }

    pub fn probed(&self) -> bool {
        if let Some(usb) = &self.dfu {
            return usb.descriptor.get().is_some();
        }
        self.config_read && self.reads > 0 && self.usb_probe
    }

    pub fn complete(&self) -> bool {
        !self.test && !self.verify_llb && self.probed()
    }

    pub fn summary(&self) {
        if self.verbose {
            eprintln!(
                "VMApple | configuration read={}, boot reads={}, USB probed={}",
                self.config_read, self.reads, self.usb_probe
            );
        }
    }

    pub(super) fn firmware_svc(&mut self, pc: u64, service: u16) {
        if self.disk_boot && self.verbose && pc.wrapping_sub(RESET) < ROM_SIZE as u64 {
            let index = self.trace.calls % self.trace.services.len();
            self.trace.services[index] = (pc, service);
            self.trace.calls += 1;
        }
    }

    fn trace_services(&self) {
        if self.trace.calls != 0 {
            let mut last = self.trace.services;
            let slots = last.len();
            last.rotate_left(self.trace.calls % slots);
            eprintln!(
                "VMApple | firmware SVCs={} recent (PC, immediate) {:x?}",
                self.trace.calls,
                &last[slots.saturating_sub(self.trace.calls)..]
            );
        }
    }

    pub(super) fn record_boot_exception(&mut self, pc: u64, esr: u64, far: u64) {
        self.trace.exceptions += 1;
        if self.trace.exceptions <= 16 {
            eprintln!("VMApple | synchronous exception PC={pc:#x} ESR={esr:#x} FAR={far:#x}");
        }
    }

    pub(super) fn reset_request(&self, pc: u64) -> anyhow::Error {
        let Some(bus) = &self.platform.bus else {
            return anyhow::anyhow!("reset without disk storage");
        };

        self.trace_services();
        DiskReset {
            pc,
            activity: bus.disk_activity(),
            summary: self.boot_summary(),
        }
        .into()
    }

    pub(super) fn boot_summary(&self) -> String {
        self.trace.summary()
    }

    // Snapshot the call site while the USB status load is still pending.
    // Avoid tracing every dispatch after XNU starts.
    pub(super) fn boot_access(
        &mut self,
        pc: u64,
        lr: u64,
        pa: u64,
        load: bool,
        history: &[u64; 16],
        entries: u64,
    ) {
        if !self.disk_boot {
            return;
        }
        self.trace.pc = pc;
        if self.verbose && load && pa == BDIF_USB_STATUS && self.trace.usb_queries == 0 {
            self.trace_services();
            let mut recent = *history;
            recent.rotate_left(entries as usize % history.len());
            eprintln!(
                "VMApple | before USB status read PC={pc:#x} LR={lr:#x}, {}, dispatch PCs {recent:x?}",
                self.trace.summary()
            );
        }
    }

    pub fn access(
        &mut self,
        ram: &GuestMemory,
        cache: &mut Cache,
        pa: u64,
        bytes: &mut [u8],
        load: bool,
    ) -> Result<()> {
        ensure!(
            matches!(bytes.len(), 1 | 2 | 4 | 8) && pa.is_multiple_of(bytes.len() as u64),
            "invalid BDIF register width or alignment at {pa:#x}"
        );
        let index = ((pa - BDIF) >> 16) as usize;
        let reg = pa & 0xffff;
        if index == BDIF_USB_INDEX
            && let Some(usb) = &mut self.dfu
        {
            return usb.access(self.board, ram, cache, reg, bytes, load);
        }
        if index == BDIF_USB_INDEX && reg == 0 && load {
            if self.disk_boot {
                // The firmware can probe for USB even when booting from disk.
                self.trace.usb_queries += 1;
                if self.verbose && self.trace.usb_queries == 1 {
                    eprintln!("VMApple | BDIF USB disconnected, continuing firmware execution");
                }
            } else {
                self.usb_probe = self.config_read && self.reads > 0;
                if self.verbose {
                    eprintln!("VMApple | USB status read at {pa:#x}");
                }
            }
            bytes.fill(0);
            return Ok(());
        }
        if index >= DISKS.len() {
            bail!("unknown VMApple boot device at {pa:#x}");
        }
        if load {
            let value: u64 = match reg {
                0 | 0x10 | 0x400 => 1,
                4 => 2,
                8 => 0x420,
                0x420 => DISKS[index].1 / SECTOR_SIZE,
                0x434 => 0,
                _ => bail!("unknown boot device read at {pa:#x}"),
            };
            bytes.copy_from_slice(&value.to_le_bytes()[..bytes.len()]);
        } else {
            let mut word = [0; 8];
            word[..bytes.len()].copy_from_slice(bytes);
            let value = u64::from_le_bytes(word);
            match reg {
                0x408 => self.request(ram, cache, index, value)?,
                0 | 4 | 0x10 | 0x400 | 0x404 => {}
                _ => bail!("unknown boot device write at {pa:#x} value={value:#x}"),
            }
        }
        Ok(())
    }

    fn request(
        &mut self,
        ram: &GuestMemory,
        cache: &mut Cache,
        index: usize,
        address: u64,
    ) -> Result<()> {
        // BDIF issues three little-endian descriptors in guest DRAM.
        let ptr = |pa, len| {
            self.board
                .ram(pa, len)
                .with_context(|| format!("invalid BDIF DMA {pa:#x} + {len}"))
        };
        let base = ptr(address, 48)?;
        let field = |n| ram.read_plain::<u64>(base + n);
        let size = |n| ram.read_plain::<u32>(base + n);
        let result = field(32)?;
        let status = ptr(result, 1)?;
        ensure!(
            size(40)? == 1 && size(8)? == 16,
            "invalid BDIF descriptor sizes"
        );
        let sector = ptr(field(0)?, 16)?;
        let offset = u64::from(ram.read_plain::<u32>(sector + 8)?) * SECTOR_SIZE;
        let data = field(16)?;
        let len = size(24)? as usize;
        let flags = size(28)?;
        let target = ptr(data, len)?;
        let capacity = DISKS[index].1;
        let valid_size = len != 0 && (flags == BDIF_READ || len <= MAX_REQUEST);
        ensure!(
            valid_size && offset + len as u64 <= capacity,
            "invalid boot transfer offset={offset:#x} size={len}"
        );
        let device = if index == 0 { "root" } else { "AUX" };
        let status_byte = match flags {
            BDIF_READ => {
                // Stage 2 can request an entire kernel collection in one descriptor.
                for start in (0..len).step_by(MAX_REQUEST) {
                    let count = (len - start).min(MAX_REQUEST);
                    let position = start as u64;
                    let disk_offset = offset + position;
                    let guest_address = data + position;
                    let ram_offset = target + position;
                    self.buffer.resize(count, 0);
                    if self.disk_boot {
                        self.boot_io(index, disk_offset, false)?;
                    } else if let Some(file) = &mut self.disks[index] {
                        file.seek(SeekFrom::Start(disk_offset))?;
                        file.read_exact(&mut self.buffer)?;
                    } else {
                        // A missing disk must not expose bytes from the previous transfer.
                        self.buffer.fill(0);
                    }
                    for page in guest_address / PAGE..=(guest_address + count as u64 - 1) / PAGE {
                        cache.written(page * PAGE);
                    }
                    ram.write_at(ram_offset, &self.buffer)?;
                    if self.disk_boot && self.verbose {
                        self.verify_boot_read(ram, device, disk_offset, guest_address, ram_offset)?;
                    }
                }
                if !self.disk_boot
                    && self.verbose
                    && (self.reads < 2 || self.reads.is_multiple_of(1024))
                {
                    eprintln!(
                        "VMApple | {device} read offset={offset:#x} bytes={len} DMA={data:#x}"
                    );
                }
                self.reads += 1;
                0u8
            }
            BDIF_WRITE if self.disk_boot => {
                self.buffer.resize(len, 0);
                ram.read_at(target, &mut self.buffer)?;
                self.boot_io(index, offset, true)?;
                0
            }
            BDIF_WRITE => 1, // Disks are read-only during the probe.
            _ => bail!("unknown BDIF operation {flags:#x}"),
        };
        if self.disk_boot {
            let write = flags == BDIF_WRITE;
            let number = self.trace.transfer(index, write);
            if index == 0 && !write && len >= 128 << 10 {
                let source = self
                    .boot_ranges
                    .iter()
                    .find(|range| offset >= range.start && offset + len as u64 <= range.end)
                    .map_or("unknown", |range| range.name);
                eprintln!(
                    "VMApple | boot payload partition={source} offset={offset:#x} bytes={len}"
                );
            }
            if self.verbose {
                let operation = if write { "write" } else { "read" };
                eprintln!(
                    "VMApple | BDIF #{number} {device} {operation} offset={offset:#x} bytes={len} DMA={data:#x} PC={:#x}",
                    self.trace.pc
                );
            }
        }
        cache.written(result);
        ram.write_plain(status, &status_byte)?;
        Ok(())
    }

    fn verify_boot_read(
        &mut self,
        ram: &GuestMemory,
        device: &str,
        disk_offset: u64,
        guest_address: u64,
        ram_offset: u64,
    ) -> Result<()> {
        let mut readback = [0u8; 4096];
        for (index, expected) in self.buffer.chunks(readback.len()).enumerate() {
            let position = (index * readback.len()) as u64;
            let actual = &mut readback[..expected.len()];
            ram.read_at(ram_offset + position, actual)?;
            ensure!(
                actual == expected,
                "{device} DMA mismatch at disk offset {:#x}, guest address {:#x}",
                disk_offset + position,
                guest_address + position
            );
        }
        self.trace.verified += self.buffer.len() as u64;
        Ok(())
    }

    fn boot_io(&mut self, index: usize, offset: u64, write: bool) -> Result<()> {
        self.platform
            .bus
            .as_mut()
            .context("missing boot storage")?
            .boot_disk(index)?
            .boot_io(offset, &mut self.buffer, write)
            .with_context(|| {
                format!(
                    "BDIF {} {} at {offset:#x}, {} bytes",
                    DISKS[index].0,
                    if write { "write" } else { "read" },
                    self.buffer.len()
                )
            })
    }
}

fn read_identity(dir: &Path) -> Result<u64> {
    let mut identity = String::with_capacity(18);
    File::open(dir.join("ecid"))?
        .take(18)
        .read_to_string(&mut identity)?;
    let identity = identity.trim();
    ensure!(
        identity.len() == 16 && identity.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "invalid VMApple ECID"
    );
    Ok(u64::from_str_radix(identity, 16)?)
}

pub(super) fn installed_userspace(output: &str) -> bool {
    let mut lines = output.lines();
    !output.contains("Restore environment starting.")
        && !output.contains("BSD root: md0")
        && lines.any(|line| line.starts_with("Darwin Kernel Version 27."))
        && lines.any(|line| line.starts_with("BSD root: disk"))
        && lines.any(|line| {
            line.starts_with("com.apple.xpc.launchd|") && line.contains("hello, launchd UUID:")
        })
}

pub fn firmware(path: &Path, dir: &Path, verbose: bool) -> Result<()> {
    run_firmware(path, dir, verbose, Probe::Storage)
}

pub fn dfu(path: &Path, dir: &Path, verbose: bool) -> Result<()> {
    run_firmware(path, dir, verbose, Probe::Dfu)
}

// Run the unmodified ROM against a staged, read-only AUX before committing
// a new personalization. No root disk, VM keys or real NVRAM are required.
pub fn verify_llb(path: &Path, dir: &Path, verbose: bool) -> Result<()> {
    run_firmware(path, dir, verbose, Probe::Llb)
}

fn run_firmware(path: &Path, dir: &Path, verbose: bool, probe: Probe) -> Result<()> {
    let mut rom = Vec::new();
    File::open(path)
        .with_context(|| path.display().to_string())?
        .take(ROM_SIZE as u64 + 1)
        .read_to_end(&mut rom)?;
    let identity = read_identity(dir)?;
    let mut devices = Devices::new(RAM, identity, verbose);
    devices.verify_llb = matches!(probe, Probe::Llb);

    for (index, (name, size)) in DISKS.into_iter().enumerate() {
        let path = dir.join(name);
        if index == 0 && (devices.verify_llb || !path.try_exists()?) {
            continue;
        }

        let file = File::open(&path)?;
        let info = file.metadata()?;
        ensure!(
            info.is_file() && info.len() == size,
            "invalid {name}, expected {size} bytes"
        );
        devices.disks[index] = Some(file);
    }

    if verbose {
        eprintln!(
            "VMApple | reset PC={RESET:#x}, ROM={} bytes, RAM at {:#x}",
            rom.len(),
            devices.board.base
        );
    }

    if matches!(probe, Probe::Dfu) {
        let usb = dfu::Dfu::default();
        let descriptor = usb.descriptor.clone();
        devices.dfu = Some(usb);
        devices.start(&rom)?;
        println!("{}", descriptor.get().context("missing DFU descriptor")?);
        return Ok(());
    }

    devices.start(&rom)?;
    if matches!(probe, Probe::Storage) {
        println!("VMApple firmware probe passed | boot storage read, USB restore probe reached");
    }

    Ok(())
}

pub(super) fn check(verbose: bool) -> Result<()> {
    let mut devices = Devices::new(8 << 20, 1, verbose);
    devices.test = true;
    let report = devices.start(include_bytes!(concat!(env!("OUT_DIR"), "/apple.bin")))?;
    ensure!(report.serial == "PASS\n", "invalid VMApple test output");
    Ok(())
}

fn report_final_nvram(bus: &mut pci::Bus) {
    let mut banks = vec![0; 2 * CHRP_BANK_BYTES];
    if let Err(err) = bus.nvram(&mut banks) {
        eprintln!("VMApple | final NVRAM read failed: {err:#}");
        return;
    }

    for (index, bank) in banks.chunks_exact(CHRP_BANK_BYTES).enumerate() {
        if &bank[4..9] != b"nvram" {
            continue;
        }

        let generation = u32::from_le_bytes(bank[20..24].try_into().unwrap());
        let mut recovery = false;
        let mut reason = "absent";
        for partition in [&bank[48..CHRP_COMMON_END], &bank[CHRP_COMMON_END + 16..]] {
            let records = partition.split(|&byte| byte == 0);
            for record in records {
                if record.is_empty() {
                    break;
                }
                let recover = record == b"boot-command=recover";
                let recover_system = record == b"boot-command=recover-system";
                recovery |= recover || recover_system;
                if let Some(value) = record.strip_prefix(b"iboot-failure-reason=") {
                    let valid_len = (1..=16).contains(&value.len());
                    let hex_bytes = |byte: &u8| byte.is_ascii_hexdigit() || *byte == b'x';
                    reason = if valid_len && value.iter().all(hex_bytes) {
                        std::str::from_utf8(value).unwrap_or("unknown")
                    } else {
                        "unknown"
                    };
                }
            }
        }

        eprintln!(
            "VMApple | final bank={index} generation={generation} recovery_command={recovery} iboot_failure_reason={reason} (record hints only)"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::system::{Access, board::CFG};
    use std::io::Write;

    #[test]
    fn disk_boot_rejects_restore_or_partial_output() {
        let serial = "Darwin Kernel Version 27.3.0\nBSD root: disk3s1\ncom.apple.xpc.launchd|t <Notice>: hello, launchd UUID: test\n";
        assert!(installed_userspace(serial));
        assert!(!installed_userspace(&serial.replace("disk3s1", "md0")));
        assert!(!installed_userspace(
            &serial.replace("launchd UUID", "unrelated")
        ));
        assert!(!installed_userspace(&format!(
            "{serial}Restore environment starting."
        )));
    }

    #[test]
    fn pac_context_switch_and_el1_borrow() {
        let mut vp = Vp::for_test(RESET, 0);
        vp.boot.target = Target::Xnu(Box::new(Devices::new(4096, 7, false)));
        vp.apple_hvc(0xc1000000).unwrap();
        vp.apple_hvc(0xc1000001).unwrap();
        let [b_id, el0_id] = [vp.frame.x[2], vp.frame.x[3]];
        let original = vp.boot.target.apple().unwrap().diversifier(true).unwrap();
        let original_b = vp.regs[&0xc10a];
        vp.frame.x[1] = !b_id;
        vp.apple_hvc(0xc1000003).unwrap();
        vp.frame.x[1] = b_id;
        vp.apple_hvc(0xc1000003).unwrap();
        assert_eq!(vp.regs[&0xc10a], original_b);
        vp.frame.x[1] = !el0_id;
        vp.apple_hvc(0xc1000004).unwrap();
        let second = vp.boot.target.apple().unwrap().diversifier(true);
        assert_ne!(second, Some(original));
        vp.frame.x[1] = 1;
        vp.frame.x[2] = el0_id;
        vp.apple_hvc(0xc1000005).unwrap();
        let dev = vp.boot.target.apple().unwrap();
        assert_eq!(dev.diversifier(false), Some(original));
        assert_eq!(dev.diversifier(true), second);
        vp.frame.x[1] = 0;
        vp.apple_hvc(0xc1000005).unwrap();
        assert_eq!(vp.boot.target.apple().unwrap().diversifier(false), None);
    }

    #[test]
    fn disk_boot_observes_disconnected_usb_without_completing_a_probe() {
        let mut dev = Devices::new(1 << 20, 7, false);
        let ram = dev.memory(&[0; 4]).unwrap();
        let mut cache = Cache::default();
        let mut word = [0xff; 4];
        dev.disk_boot = true;
        dev.reads = 36;
        dev.config_read = true;
        for queries in 1..=2 {
            dev.access(&ram, &mut cache, BDIF_USB_STATUS, &mut word, true)
                .unwrap();
            assert_eq!(word, [0; 4]);
            assert_eq!(dev.trace.usb_queries, queries);
            assert!(!dev.complete());
        }
        assert!(
            dev.access(&ram, &mut cache, BDIF_USB_STATUS, &mut word, false)
                .is_err()
        );
        dev.disk_boot = false;
        dev.access(&ram, &mut cache, BDIF_USB_STATUS, &mut word, true)
            .unwrap();
        assert!(dev.complete());
    }

    #[test]
    fn disk_requests_are_confined_to_ram_and_read_only() {
        let mut devices = Devices::new(1 << 20, 7, false);
        let ram = devices.memory(&[0; 4]).unwrap();
        let base = devices.board.base;
        let mut cache = Cache::default();
        for (off, value) in [
            (0, base + 64),
            (8, 16),
            (16, base + 512),
            (24, 512 | (0x10001 << 32)),
            (32, base + 80),
            (40, 1),
        ] {
            ram.write_plain(off, &value).unwrap();
        }
        devices.request(&ram, &mut cache, 1, base).unwrap();
        assert_eq!(ram.read_plain::<u8>(80).unwrap(), 1);
        assert_eq!(devices.reads, 0);

        ram.write_plain(24, &(512u64 | (0x30001 << 32))).unwrap();
        for ptr in [RESET, CFG, BDIF, base + (1 << 20) - 1, u64::MAX] {
            ram.write_plain(16, &ptr).unwrap();
            assert!(devices.request(&ram, &mut cache, 1, base).is_err());
        }
        ram.write_plain(16, &(base + 512)).unwrap();
        ram.write_plain(72, &u32::MAX).unwrap();
        assert!(devices.request(&ram, &mut cache, 1, base).is_err());
        ram.write_plain(72, &0u32).unwrap();
        ram.write_plain(32, &RESET).unwrap();
        assert!(devices.request(&ram, &mut cache, 1, base).is_err());
        assert_eq!(devices.reads, 0);

        ram.write_plain(32, &(base + 80)).unwrap();
        devices.buffer.resize(512, 0xff);
        ram.write_plain(512, &u64::MAX).unwrap();
        devices.request(&ram, &mut cache, 0, base).unwrap();
        assert_eq!(ram.read_plain::<u64>(512).unwrap(), 0);
        assert_eq!(devices.reads, 1);
    }

    #[test]
    fn large_boot_read_is_one_descriptor_with_bounded_staging() {
        // Size of the first kernel collection read by 26C91 iBootStage2.
        const LEN: usize = 23_330_304;
        let mut devices = Devices::new(24 << 20, 7, false);
        let ram = devices.memory(&[0; 4]).unwrap();
        let base = devices.board.base;
        let mut cache = Cache::default();
        let target = 4096u64;
        for (offset, value) in [
            (0, base + 64),
            (8, 16),
            (16, base + target),
            (24, LEN as u64 | (u64::from(BDIF_READ) << 32)),
            (32, base + 80),
            (40, 1),
        ] {
            ram.write_plain(offset, &value).unwrap();
        }
        ram.write_plain(72, &1u32).unwrap();
        ram.write_plain(80, &0xffu8).unwrap();
        ram.write_plain(target + LEN as u64, &0xaau8).unwrap();

        // A nonzero disk offset and distinct markers on both sides of
        // each chunk boundary catch repeated reads and misplaced DMA.
        let path =
            std::env::temp_dir().join(format!("mago-bdif-{:016x}", getrandom::u64().unwrap()));
        let mut file = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let markers = [
            0,
            MAX_REQUEST - 1,
            MAX_REQUEST,
            2 * MAX_REQUEST - 1,
            2 * MAX_REQUEST,
            LEN - 1,
        ];
        for (index, position) in markers.into_iter().enumerate() {
            file.seek(SeekFrom::Start(SECTOR_SIZE + position as u64))
                .unwrap();
            file.write_all(&[1 + index as u8]).unwrap();
        }
        devices.disks[0] = Some(file);
        let result = devices.request(&ram, &mut cache, 0, base);
        drop(devices.disks[0].take());
        std::fs::remove_file(path).unwrap();
        result.unwrap();
        for (index, position) in markers.into_iter().enumerate() {
            assert_eq!(
                ram.read_plain::<u8>(target + position as u64).unwrap(),
                1 + index as u8
            );
        }
        assert_eq!(ram.read_plain::<u8>(80).unwrap(), 0);
        assert_eq!(ram.read_plain::<u8>(target + LEN as u64).unwrap(), 0xaa);
        assert_eq!(devices.reads, 1);
        assert!(devices.buffer.capacity() <= MAX_REQUEST);

        // A bad tail must be rejected before the first byte is copied.
        ram.write_plain(80, &0xffu8).unwrap();
        ram.write_plain(72, &((ROOT_SIZE / SECTOR_SIZE) as u32 - 1))
            .unwrap();
        assert!(devices.request(&ram, &mut cache, 0, base).is_err());
        assert_eq!(ram.read_plain::<u8>(target).unwrap(), 1);
        ram.write_plain(72, &0u32).unwrap();
        let invalid_target = base + devices.board.size as u64 - LEN as u64 + 1;
        ram.write_plain(16, &invalid_target).unwrap();
        assert!(devices.request(&ram, &mut cache, 0, base).is_err());
        assert_eq!(ram.read_plain::<u8>(80).unwrap(), 0xff);
        assert_eq!(devices.reads, 1);
    }

    #[test]
    fn physical_map_separates_rom_config_and_ram() {
        let devices = Devices::new(1 << 20, 0x9876, false);
        let ram = devices.memory(&[1, 2, 3, 4]).unwrap();
        let map = devices.board;
        assert!(map.offset(RESET, 4, Access::Write).is_none());
        assert!(map.offset(CFG, 4, Access::Fetch).is_none());
        assert!(
            map.offset(RESET + ROM_SIZE as u64 - 1, 2, Access::Read)
                .is_none()
        );
        assert!(map.ram(u64::MAX, 8).is_none());
        assert!(map.ram(map.base + map.size as u64, 1).is_none());
        let addr = map.offset(CFG + 24, 8, Access::Read).unwrap();
        assert_eq!(ram.read_plain::<u64>(addr).unwrap(), 0x9876);
        let addr = map.offset(RESET, 4, Access::Fetch).unwrap();
        assert_eq!(ram.read_plain::<u32>(addr).unwrap(), 0x04030201);
    }

    #[test]
    fn host_stop_respects_power_button_grace() {
        let mut dev = Devices::new(1 << 20, 7, false);
        let mut vp = Vp::for_test(RESET, 0);
        let ram = dev.memory(&[0; 4]).unwrap();
        dev.stop.store(true, Ordering::Release);

        dev.service_boot(&ram, &mut vp.cache, &vp.gic.dist).unwrap();
        assert!(dev.shutdown_started.is_some() && !dev.host_stop && !dev.power_released);

        dev.shutdown_started = Some(Instant::now() - SHUTDOWN_GRACE - Duration::from_secs(1));
        dev.service_boot(&ram, &mut vp.cache, &vp.gic.dist).unwrap();
        assert!(dev.host_stop && dev.power_released);
    }

    #[test]
    fn late_gpio_enable_gets_one_complete_pulse() {
        let mut dev = Devices::new(1 << 20, 7, false);
        let mut vp = Vp::for_test(RESET, 0);
        let ram = dev.memory(&[0; 4]).unwrap();
        dev.stop.store(true, Ordering::Release);
        dev.shutdown_started = Some(Instant::now() - Duration::from_secs(3));
        assert!(dev.service_boot(&ram, &mut vp.cache, &vp.gic.dist).unwrap());
        assert!(!dev.host_stop && !dev.power_armed_pulse);
        dev.power_pressed_at = Some(Instant::now() - POWER_PRESS);
        assert!(dev.service_boot(&ram, &mut vp.cache, &vp.gic.dist).unwrap());
        assert!(dev.power_released);
        dev.platform.enable_power_button();
        assert!(dev.service_boot(&ram, &mut vp.cache, &vp.gic.dist).unwrap());
        assert!(dev.power_pressed_at.is_some() && !dev.power_released);
        dev.power_pressed_at = Some(Instant::now() - POWER_PRESS);
        assert!(dev.service_boot(&ram, &mut vp.cache, &vp.gic.dist).unwrap());
        assert!(!dev.service_boot(&ram, &mut vp.cache, &vp.gic.dist).unwrap());
        assert!(dev.power_released && !dev.host_stop);
    }

    #[test]
    fn polled_power_key_keeps_full_grace_in_trial() {
        let mut dev = Devices::new(1 << 20, 7, false);
        let mut vp = Vp::for_test(RESET, 0);
        let ram = dev.memory(&[0; 4]).unwrap();
        dev.trial = true;
        dev.stop.store(true, Ordering::Release);
        dev.service_boot(&ram, &mut vp.cache, &vp.gic.dist).unwrap();
        dev.platform.power_polled = true;
        dev.power_pressed_at = Some(Instant::now() - POWER_PRESS);
        dev.shutdown_started = Some(Instant::now() - Duration::from_secs(3));
        dev.service_boot(&ram, &mut vp.cache, &vp.gic.dist).unwrap();
        assert!(dev.power_released && !dev.host_stop);
    }

    #[test]
    fn masked_trial_does_not_wait_for_an_undeliverable_interrupt() {
        let mut dev = Devices::new(1 << 20, 7, false);
        let mut vp = Vp::for_test(RESET, 0);
        let ram = dev.memory(&[0; 4]).unwrap();
        dev.trial = true;
        dev.stop.store(true, Ordering::Release);
        dev.service_boot(&ram, &mut vp.cache, &vp.gic.dist).unwrap();
        assert!(!dev.power_released && !dev.power_armed_pulse);
        dev.power_pressed_at = Some(Instant::now() - POWER_PRESS);
        dev.shutdown_started = Some(Instant::now() - Duration::from_secs(3));
        dev.service_boot(&ram, &mut vp.cache, &vp.gic.dist).unwrap();
        assert!(dev.host_stop && dev.power_released);
    }
}
