//! Modern VirtIO PCI transport on the VMApple root complex. Bus 0 only,
//! one 64-bit BAR per endpoint, wired INTx, no host PCI access.
mod net_trace;

use super::{
    IoProfile,
    block::{Disk, Overlay},
    net::Net,
    queue::{Dma, MAX_QUEUE, Queue},
};
use anyhow::{Context, Result, ensure};
use std::path::Path;
use std::time::{Duration, Instant};
use virt_support_gic::Distributor;

pub(super) const ECAM: u64 = 0x4000_0000;
pub(super) const PCI_SIZE: usize = 0x2fff_0000;
const WINDOW: u64 = 0x5000_0000;
const BAR_MASK: u64 = !0x3fff;
const VERSION_1: u64 = 1 << 32;
const DRIVER_OK: u8 = 4;
const FEATURES_OK: u8 = 8;
const FAILED: u8 = 128;
const AUXILIARY_SLOT: usize = 3;
const AUXILIARY_INDEX: usize = AUXILIARY_SLOT - 1;
const NET_CSUM: u64 = 1;
const NET_GUEST_CSUM: u64 = 1 << 1;
const NET_MAC: u64 = 1 << 5;
const NET_STATUS: u64 = 1 << 16;

pub(super) struct Bus {
    functions: Vec<Function>,
    restore_usb: bool,
}

impl Bus {
    pub fn open(dir: &Path, verbose: bool, restore_usb: bool) -> Result<Self> {
        Self::with_disks(dir, verbose, restore_usb, None)
    }

    pub fn with_disks(
        dir: &Path,
        verbose: bool,
        restore_usb: bool,
        trial: Option<&[Overlay; 2]>,
    ) -> Result<Self> {
        let disk = |index: usize| {
            let overlay = trial.map(|pair| pair[index].clone());
            Disk::open(dir, index, verbose, overlay)
        };
        Ok(Self {
            functions: vec![
                Function::new(Some(disk(1)?), verbose),
                Function::new(Some(disk(0)?), verbose),
                Function::new(None, verbose),
            ],
            restore_usb,
        })
    }

    pub fn access(
        &mut self,
        dma: &mut Dma<'_>,
        dist: &Distributor,
        pa: u64,
        bytes: &mut [u8],
        load: bool,
    ) -> Result<()> {
        ensure!(
            pa >= ECAM && super::platform::handles(pa, bytes.len()),
            "invalid VMApple PCI access at {pa:#x}"
        );
        if load {
            bytes.fill(0xff);
        }
        let slot = if pa < WINDOW {
            let devfn = (pa - ECAM) >> 12;
            if devfn == 0 && load {
                let mut bridge = [0u8; 4096];
                bridge[..4].copy_from_slice(&0x00081b36u32.to_le_bytes());
                bridge[11] = 6;
                bridge[44..48].copy_from_slice(&0x11001af4u32.to_le_bytes());
                let off = (pa & 4095) as usize;
                bytes.copy_from_slice(&bridge[off..off + bytes.len()]);
            }
            if devfn == 0 || devfn & 7 != 0 {
                return Ok(());
            }
            let slot = (devfn >> 3) as usize;
            // Hide the restore-only USB mux on installed boots unless NAT takes its slot.
            if slot == AUXILIARY_SLOT
                && !self.restore_usb
                && self.functions[AUXILIARY_INDEX].net.is_none()
            {
                return Ok(());
            }
            let Some(func) = self.functions.get_mut(slot - 1) else {
                return Ok(());
            };
            func.config((pa & 4095) as usize, bytes, load);
            slot
        } else {
            let Some(index) = self.bar_index(pa) else {
                return Ok(());
            };
            self.functions[index]
                .mmio(dma, (pa & !BAR_MASK) as usize, bytes, load)
                .with_context(|| format!("VMApple PCI slot {} at {pa:#x}", index + 1))?;
            index + 1
        };
        self.functions[slot - 1].update_irq(dist, slot);
        Ok(())
    }

    pub fn enable_nat(&mut self, mac: [u8; 6]) -> Result<()> {
        ensure!(!self.restore_usb, "cannot replace restore USB");
        let function = &mut self.functions[AUXILIARY_INDEX];
        function.net = Some(Net::new(mac)?);
        if std::env::var("MAGO_ARM64_PROBE_ISC").as_deref() == Ok("1")
            && std::env::var("MAGO_RECOVERY_LINK").as_deref() == Ok("deferred")
        {
            function.defer_link = true;
            function.set_carrier(false);
        }
        eprintln!("VMApple | VirtIO net enabled, user-mode NAT with DHCP and DNS");
        Ok(())
    }

    pub fn enable_input(&mut self, source: &super::input::PreviewInput) {
        for tablet in [false, true] {
            let mut f = Function::new(None, true);
            f.input = Some(super::input::Input::new(source, tablet));
            self.functions.push(f);
        }
        eprintln!("VMApple | VirtIO keyboard and tablet offered, guest drivers required");
    }

    pub fn keyboard_ready(&self) -> bool {
        self.functions.get(3).is_some_and(Function::ready)
    }

    pub fn power_key(&mut self, pressed: bool) {
        if let Some(f) = self.functions.get_mut(3)
            && f.ready()
            && let Some(input) = &mut f.input
        {
            input.power(pressed);
            eprintln!("VMApple | VirtIO power key pressed={pressed}");
        }
    }

    pub fn poll_net(&mut self, dma: &mut Dma<'_>, dist: &Distributor) -> Result<bool> {
        let mut notified = false;
        for (i, f) in self.functions.iter_mut().enumerate().skip(3) {
            if f.ready()
                && let Some(input) = &mut f.input
                && input.service(dma, &mut f.queues, false)?
            {
                f.pending = true;
                f.update_irq(dist, i + 1);
                notified = true;
            }
        }
        let function = &mut self.functions[AUXILIARY_INDEX];
        if function.net.is_some() && function.ready() {
            if function.link_start.is_some() && function.publish_link(Instant::now()) {
                function.update_irq(dist, AUXILIARY_SLOT);
                notified = true;
            }
            function.sample_net(dma, false);
        }
        if function.ready()
            && let Some(net) = &mut function.net
            && net.service(
                dma,
                &mut function.queues,
                false,
                function.driver_features & NET_GUEST_CSUM != 0,
                function.driver_features & NET_CSUM != 0,
            )?
        {
            function.pending = true;
            function.update_irq(dist, AUXILIARY_SLOT);
            return Ok(true);
        }

        Ok(notified)
    }

    pub fn pace_tcp(&self) -> bool {
        self.functions[AUXILIARY_INDEX]
            .net
            .as_ref()
            .is_some_and(Net::pace_tcp)
    }

    pub fn report_net(&self) {
        if let Some(d) = &self.functions[1].disk {
            eprintln!(
                "VMApple | TSS58 rootio reads={} writes={} syncs={} read_us={} write_us={} sync_us={} peak_us={} over10ms={}",
                d.reads,
                d.writes,
                d.flushes + d.barriers,
                d.service_us[0],
                d.service_us[1],
                d.service_us[2],
                d.peak_us,
                d.slow
            );
        }
        for f in self.functions.iter().skip(3) {
            if let Some(input) = &f.input {
                eprintln!(
                    "VMApple | {} ready={} events={}",
                    input.name(),
                    f.ready(),
                    input.delivered
                );
            }
        }
        let function = &self.functions[AUXILIARY_INDEX];
        if let Some(net) = &function.net {
            function.report_transport(net);
            eprintln!(
                "VMApple | TSS59 carrier deferred={} generation={} up={} notified={} acknowledged={} irq_pending={} gen_reads={} intx_masked={}",
                u8::from(function.defer_link),
                function.generation,
                net.config[6] & 1,
                function.link_changes,
                function.link_acks,
                u8::from(function.config_pending),
                function.gen_reads,
                u8::from(function.command & 0x400 != 0)
            );
            net.report(function.ready());
        }
    }

    pub fn boot_disk(&mut self, index: usize) -> Result<&mut Disk> {
        // BDIF orders root before AUX, unlike the PCI slots.
        let slot = match index {
            0 => 1,
            1 => 0,
            _ => anyhow::bail!("invalid boot disk"),
        };
        self.functions[slot]
            .disk
            .as_mut()
            .context("missing boot disk")
    }

    fn bar_index(&self, pa: u64) -> Option<usize> {
        self.functions
            .iter()
            .position(|func| func.command & 2 != 0 && func.bar == pa & BAR_MASK)
    }

    // A notify write can drain both USB queues. Attribute the trigger
    // to the addressed doorbell and measure actual queue work separately.
    pub fn notify_name(&self, pa: u64) -> Option<&'static str> {
        if pa < WINDOW {
            return None;
        }
        match (self.bar_index(pa)?, pa & !BAR_MASK) {
            (0, 0x3000) => Some("MMIO AUX q0"),
            (1, 0x3000) => Some("MMIO root q0"),
            (AUXILIARY_INDEX, 0x3000) if self.functions[AUXILIARY_INDEX].net.is_some() => {
                Some("MMIO net RX")
            }
            (AUXILIARY_INDEX, 0x3004) if self.functions[AUXILIARY_INDEX].net.is_some() => {
                Some("MMIO net TX")
            }
            (AUXILIARY_INDEX, 0x3000) => Some("MMIO USB q0"),
            (AUXILIARY_INDEX, 0x3004) => Some("MMIO USB q1"),
            _ => None,
        }
    }

    pub fn profile(&self) -> IoProfile {
        let [aux, root, usb] = [0, 1, 2].map(|i| &self.functions[i]);
        IoProfile {
            queue_time: [
                aux.service_time[0],
                root.service_time[0],
                usb.service_time[0],
                usb.service_time[1],
            ],
            usb_time: usb.service_time[0] + usb.service_time[1],
            disk_time: root.service_time[0] + aux.service_time[0],
            root_bytes: root.disk.as_ref().map_or(0, |disk| disk.written_bytes),
        }
    }

    pub fn disk_activity(&self) -> [(u64, u64); 2] {
        let [aux, root] = [0, 1].map(|i| &self.functions[i]);
        [aux, root].map(|function| {
            let disk = function.disk.as_ref();
            disk.map_or((0, 0), |disk| (disk.reads, disk.written_bytes))
        })
    }

    pub fn flush(&self) -> Result<()> {
        for dev in &self.functions {
            if let Some(disk) = &dev.disk {
                disk.flush()?;
            }
        }
        Ok(())
    }

    pub fn nvram(&mut self, data: &mut [u8]) -> Result<()> {
        self.functions[0]
            .disk
            .as_mut()
            .context("missing VMApple AUX")?
            .read_nvram(data)
    }

    pub fn mux_active(&self) -> bool {
        self.restore_usb && self.functions[AUXILIARY_INDEX].usb.in_session()
    }

    pub fn waiting_on_host(&self) -> bool {
        self.functions[AUXILIARY_INDEX].usb.waiting_on_host()
    }

    pub fn poll_restore(&mut self, dma: &mut Dma<'_>, dist: &Distributor) -> Result<bool> {
        let controller = &mut self.functions[AUXILIARY_INDEX];
        if controller.usb.connect()? {
            ensure!(controller.ready(), "USB controller offline");
            controller.service(dma)?;
            controller.update_irq(dist, AUXILIARY_SLOT);
        }
        Ok(controller.usb.done)
    }

    pub fn finish(&self) -> Result<()> {
        let usb = &self.functions[AUXILIARY_INDEX].usb;
        ensure!(usb.done, "restore host did not finish");
        self.flush()?;

        for dev in &self.functions {
            if let Some(disk) = &dev.disk {
                if dev.verbose {
                    eprintln!(
                        "VMApple | {} reads={} writes={} flushes={} barriers={} unsupported={}",
                        disk.name,
                        disk.reads,
                        disk.writes,
                        disk.flushes,
                        disk.barriers,
                        disk.unsupported
                    );
                }

                ensure!(disk.reads > 0, "{} never read by the guest", disk.name);
                ensure!(
                    !usb.confirm_writes || disk.writes > 0,
                    "restore reported success without writing {}",
                    disk.name
                );
            }
        }
        Ok(())
    }
}

struct Function {
    command: u16,
    bar: u64,
    line: u8,
    pending: bool,
    config_pending: bool,
    generation: u8,
    gen_reads: u64,
    defer_link: bool,
    link_start: Option<Instant>,
    link_changes: u64,
    link_acks: u64,
    device_sel: u32,
    driver_sel: u32,
    driver_features: u64,
    status: u8,
    selected: u16,
    queues: Vec<Queue>,
    disk: Option<Disk>,
    verbose: bool,
    usb: super::usb::Usb,
    net: Option<Net>,
    trace: net_trace::Trace,
    input: Option<super::input::Input>,
    service_time: [Duration; 2],
}

impl Function {
    fn new(disk: Option<Disk>, verbose: bool) -> Self {
        let queue_count = if disk.is_some() { 1 } else { 2 };
        Self {
            command: 0,
            bar: 0,
            line: 0,
            pending: false,
            config_pending: false,
            generation: 0,
            gen_reads: 0,
            defer_link: false,
            link_start: None,
            link_changes: 0,
            link_acks: 0,
            device_sel: 0,
            driver_sel: 0,
            driver_features: 0,
            status: 0,
            selected: 0,
            queues: (0..queue_count).map(|_| Queue::new()).collect(),
            disk,
            verbose,
            usb: Default::default(),
            net: None,
            trace: Default::default(),
            input: None,
            service_time: [Duration::ZERO; 2],
        }
    }

    fn set_carrier(&mut self, up: bool) {
        if let Some(net) = &mut self.net {
            let value = (net.config[6] & !1) | u8::from(up);
            if value != net.config[6] {
                net.config[6] = value;
                self.generation = self.generation.wrapping_add(1);
            }
        }
    }

    // One attachment per negotiation. Do not rely on a guest queue kick
    // to deliver a configuration change to a driver waiting for carrier.
    fn publish_link(&mut self, now: Instant) -> bool {
        if !self.ready()
            || !self.defer_link
            || self.driver_features & NET_STATUS == 0
            || !self
                .link_start
                .is_some_and(|t| now.saturating_duration_since(t) >= Duration::from_secs(1))
        {
            return false;
        }
        self.link_start = None;
        self.set_carrier(true);
        self.config_pending = true;
        self.link_changes += 1;
        eprintln!(
            "VMApple | tss59_link generation={} irq=configuration intx_masked={}",
            self.generation,
            self.command & 0x400 != 0
        );
        true
    }

    fn interrupt(&self) -> bool {
        self.pending || self.config_pending
    }

    fn ready(&self) -> bool {
        let required = DRIVER_OK | FEATURES_OK;
        self.command & 4 != 0 && self.status & (required | FAILED) == required
    }

    fn update_irq(&self, dist: &Distributor, slot: usize) {
        dist.set_spi_irq(
            64 + slot as u32,
            self.interrupt() && self.command & 0x400 == 0,
        );
    }

    fn config(&mut self, off: usize, data: &mut [u8], read: bool) {
        if off >= 256 {
            if read {
                data.fill(0);
            }
            return;
        }
        let block = self.disk.is_some();
        let mut b = [0u8; 256];
        b[0..4].copy_from_slice(&(if block { 0x1a00106bu32 } else { 0x1a01106b }).to_le_bytes());
        b[4..6].copy_from_slice(&self.command.to_le_bytes());
        b[6] = 0x10 | u8::from(self.interrupt()) << 3;
        b[8..12].copy_from_slice(&(if block { 0x01000001u32 } else { 0x0c03fe01 }).to_le_bytes());
        b[32..40].copy_from_slice(&(self.bar | 4).to_le_bytes());
        b[44..48].copy_from_slice(&(if block { 0x00021af4u32 } else { 0x1a01106b }).to_le_bytes());
        if self.net.is_some() {
            b[..4].copy_from_slice(&0x10411af4u32.to_le_bytes());
            b[8..12].copy_from_slice(&0x02000001u32.to_le_bytes());
            b[44..48].copy_from_slice(&0x00011af4u32.to_le_bytes());
        }
        if self.input.is_some() {
            b[..4].copy_from_slice(&0x10521af4u32.to_le_bytes());
            b[8..12].copy_from_slice(&0x09800001u32.to_le_bytes());
            b[44..48].copy_from_slice(&0x00121af4u32.to_le_bytes());
        }
        b[52] = 0x40;
        b[60] = self.line;
        b[61] = 1;
        for (start, kind, next, len) in [
            (0x40, 1, 0x50, 56u32),
            (0x50, 3, 0x60, 1),
            (
                0x60,
                4,
                0x70,
                if self.net.is_some() {
                    8
                } else if self.input.is_some() {
                    136
                } else {
                    96
                },
            ),
            (0x70, 2, if block { 0x88 } else { 0 }, 8),
        ] {
            b[start..start + 5].copy_from_slice(&[
                9,
                next,
                if kind == 2 { 20 } else { 16 },
                kind,
                4,
            ]);
            let offset = ((start - 0x40) as u32) << 8;
            b[start + 8..start + 12].copy_from_slice(&offset.to_le_bytes());
            b[start + 12..start + 16].copy_from_slice(&len.to_le_bytes());
        }
        b[0x80] = 4;
        if block {
            // Vendor data bit 0 describes a plain (non-inline-encrypted) image.
            b[0x88..0x8f].copy_from_slice(&[9, 0, 14, 9, 0x6b, 0x10, 1]);
        }
        if read {
            data.copy_from_slice(&b[off..off + data.len()]);
        } else {
            b[off..off + data.len()].copy_from_slice(data);
            self.command = u16::from_le_bytes([b[4], b[5]]) & 0x407;
            self.bar = u64::from_le_bytes(b[32..40].try_into().unwrap()) & BAR_MASK;
            self.line = b[60];
        }
    }

    fn features(&self) -> u64 {
        if let Some(net) = &self.net {
            return VERSION_1
                | NET_MAC
                | NET_STATUS
                | if net.offer_tx_checksum() { NET_CSUM } else { 0 }
                | if net.offer_checksum() {
                    NET_GUEST_CSUM
                } else {
                    0
                };
        }
        VERSION_1
            | if self.disk.is_some() {
                (1 << 2) | (1 << 6) | (1 << 9)
            } else {
                0
            }
    }

    fn mmio(&mut self, dma: &mut Dma<'_>, off: usize, data: &mut [u8], read: bool) -> Result<()> {
        if (0x2000..0x2088).contains(&off)
            && let Some(input) = &mut self.input
        {
            input.config(off - 0x2000, data, read);
            return Ok(());
        }
        if read {
            data.fill(0);
            if self.net.is_some() {
                self.net_read(off, data.len());
            }
            match off {
                0..56 => {
                    let mut b = [0u8; 56];
                    b[0..4].copy_from_slice(&self.device_sel.to_le_bytes());
                    b[4..8].copy_from_slice(&feature_word(self.features(), self.device_sel));
                    b[8..12].copy_from_slice(&self.driver_sel.to_le_bytes());
                    b[12..16].copy_from_slice(&feature_word(self.driver_features, self.driver_sel));
                    b[16..18].fill(0xff);
                    b[18] = self.queues.len() as u8;
                    b[20] = self.status;
                    b[21] = self.generation;
                    if self.net.is_some() && off <= 21 && off + data.len() > 21 {
                        self.gen_reads += 1;
                    }
                    b[22..24].copy_from_slice(&self.selected.to_le_bytes());
                    b[26..28].fill(0xff);
                    if let Some(q) = self.queues.get(self.selected as usize) {
                        b[24..26].copy_from_slice(&q.size.to_le_bytes());
                        b[28] = u8::from(q.enabled);
                        b[30..32].copy_from_slice(&self.selected.to_le_bytes());
                        b[32..40].copy_from_slice(&q.desc.to_le_bytes());
                        b[40..48].copy_from_slice(&q.avail.to_le_bytes());
                        b[48..56].copy_from_slice(&q.used.to_le_bytes());
                    }
                    data.copy_from_slice(&b[off..off + data.len()]);
                }
                0x1000 => {
                    if let Some(net) = &mut self.net {
                        net.isr(self.pending || self.config_pending);
                    }
                    let config = std::mem::take(&mut self.config_pending);
                    data[0] = u8::from(std::mem::take(&mut self.pending)) | (u8::from(config) << 1);
                    if config {
                        self.link_acks += 1;
                        eprintln!(
                            "VMApple | tss59_link_ack isr={} generation={}",
                            data[0], self.generation
                        );
                    }
                }
                0x2000..0x2060 => {
                    if let Some(disk) = &self.disk {
                        let start = off - 0x2000;
                        data.copy_from_slice(&disk.config[start..start + data.len()]);
                    } else if let Some(net) = &self.net {
                        let start = off - 0x2000;
                        if let Some(bytes) = net.config.get(start..start + data.len()) {
                            data.copy_from_slice(bytes);
                        }
                    }
                }
                _ => {}
            }
            return Ok(());
        }
        let mut buf = [0; 8];
        buf[..data.len()].copy_from_slice(data);
        let value = u64::from_le_bytes(buf);
        let driver_was_ready = self.status & DRIVER_OK != 0;
        match off {
            0 => self.device_sel = value as u32,
            8 => self.driver_sel = value as u32,
            12 if self.driver_sel < 2 => {
                let shift = self.driver_sel * 32;
                self.driver_features = (self.driver_features & !(0xffffffffu64 << shift))
                    | ((value & 0xffffffff) << shift);
            }
            20 => {
                self.status = value as u8;
                if self.status == 0 {
                    self.pending = false;
                    self.config_pending = false;
                    self.link_start = None;
                    if self.defer_link {
                        self.set_carrier(false);
                    }
                    self.device_sel = 0;
                    self.driver_sel = 0;
                    self.driver_features = 0;
                    self.selected = 0;
                    self.queues.fill_with(Queue::new);
                    self.usb = Default::default();
                    if let Some(input) = &mut self.input {
                        input.reset();
                    }
                    if let Some(net) = &mut self.net {
                        net.reset_rx();
                    }
                } else if self.driver_features & !self.features() != 0
                    || self.driver_features & VERSION_1 == 0
                {
                    self.status &= !(DRIVER_OK | FEATURES_OK);
                }
                if !driver_was_ready && self.status & DRIVER_OK != 0 {
                    if self.defer_link {
                        if self.driver_features & NET_STATUS != 0 {
                            self.link_start = Some(Instant::now());
                        } else {
                            self.set_carrier(true);
                        }
                    }
                    if self.disk.is_none() && self.net.is_none() && self.input.is_none() {
                        self.usb.start();
                    }
                    if self.verbose {
                        let name = if let Some(disk) = &self.disk {
                            disk.name
                        } else if let Some(input) = &self.input {
                            input.name()
                        } else if self.net.is_some() {
                            "net"
                        } else {
                            "USB"
                        };
                        eprintln!("VMApple | {name} driver ready, BAR={:#x}", self.bar);
                    }
                }
            }
            22 => self.selected = value as u16,
            24..56 => {
                if let Some(q) = self.queues.get_mut(self.selected as usize)
                    && !q.enabled
                {
                    match off {
                        24 => {
                            ensure!(
                                value.is_power_of_two() && value <= u64::from(MAX_QUEUE),
                                "invalid VirtIO queue depth"
                            );
                            q.size = value as u16;
                        }
                        28 => q.enabled = value & 1 != 0,
                        32..56 => {
                            let field = match off {
                                32..40 => &mut q.desc,
                                40..48 => &mut q.avail,
                                _ => &mut q.used,
                            };
                            let mut bytes = field.to_le_bytes();
                            let start = off % 8;
                            bytes[start..start + data.len()].copy_from_slice(data);
                            *field = u64::from_le_bytes(bytes);
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        if self.net.is_some() {
            self.net_write(off, value);
        }
        if self.ready() && (!driver_was_ready || matches!(off, 0x3000 | 0x3004)) {
            self.service(dma)?;
        }
        Ok(())
    }

    fn service(&mut self, dma: &mut Dma<'_>) -> Result<()> {
        if let Some(input) = &mut self.input {
            self.pending |= input.service(dma, &mut self.queues, true)?;
            return Ok(());
        }
        if let Some(net) = &mut self.net {
            let start = self.queues[1].consumed();
            let result = net.service(
                dma,
                &mut self.queues,
                true,
                self.driver_features & NET_GUEST_CSUM != 0,
                self.driver_features & NET_CSUM != 0,
            );
            self.trace.tx_chains += u64::from(self.queues[1].consumed().wrapping_sub(start));
            self.trace.faults += u64::from(result.is_err());
            self.sample_net(dma, true);
            self.pending |= result?;
            return Ok(());
        }
        let mut start = self.verbose.then(Instant::now);

        if let Some(disk) = &mut self.disk {
            self.pending |= self.queues[0].drain(dma, |dma, c| disk.request(dma, c).map(Some))?;
        } else {
            self.pending |= self.queues[1].drain(dma, |dma, c| {
                let reply = c.read(dma)?;
                self.usb.response(&reply, self.verbose)?;
                Ok(Some(0))
            })?;
            if let Some(start) = start.as_mut() {
                let now = Instant::now();
                self.service_time[1] += now - *start;
                *start = now;
            }
            self.pending |= self.queues[0].drain(dma, |dma, c| {
                let Some(req) = self.usb.next() else {
                    return Ok(None);
                };
                Ok(Some(c.write(dma, &req)?))
            })?;
        }

        if let Some(start) = start {
            self.service_time[0] += start.elapsed();
        }

        Ok(())
    }
}

fn feature_word(features: u64, index: u32) -> [u8; 4] {
    if index < 2 {
        ((features >> (index * 32)) as u32).to_le_bytes()
    } else {
        [0; 4]
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Cache, Devices};
    use super::*;

    #[test]
    fn only_restore_enumerates_the_usb_mux() {
        let devices = Devices::new(1 << 20, 7, false);
        let ram = devices.memory(&[0; 4]).unwrap();
        let mut dma = Dma {
            board: devices.board,
            ram: &ram,
            cache: &mut Cache::default(),
        };
        let vp = crate::system::Vp::for_test(devices.board.base, 0);
        let address = ECAM + ((AUXILIARY_SLOT as u64) << 15);
        for restore_usb in [true, false] {
            let mut bus = Bus {
                functions: (0..3).map(|_| Function::new(None, false)).collect(),
                restore_usb,
            };
            let mut id = [0; 4];
            bus.access(&mut dma, &vp.gic.dist, address, &mut id, true)
                .unwrap();
            assert_eq!(
                u32::from_le_bytes(id),
                if restore_usb { 0x1a01106b } else { u32::MAX }
            );
            bus.access(&mut dma, &vp.gic.dist, address + 4, &mut [2, 0], false)
                .unwrap();
            assert_eq!(bus.functions[AUXILIARY_INDEX].command & 2 != 0, restore_usb);
            let nat = bus.enable_nat([2, 1, 2, 3, 4, 5]);
            if restore_usb {
                assert!(nat.is_err());
            } else {
                nat.unwrap();
                bus.access(&mut dma, &vp.gic.dist, address, &mut id, true)
                    .unwrap();
                assert_eq!(u32::from_le_bytes(id), 0x10411af4);
                assert_eq!(
                    bus.functions[AUXILIARY_INDEX].features(),
                    VERSION_1 | (1 << 1) | (1 << 5) | (1 << 16)
                );
            }
        }
    }

    #[test]
    fn input_devices_only_enumerate_on_request() {
        let mut bus = Bus {
            functions: (0..3).map(|_| Function::new(None, false)).collect(),
            restore_usb: false,
        };
        let source = super::super::input::PreviewInput::new(Default::default());
        bus.enable_input(&source);
        assert!(!bus.keyboard_ready());
        assert_eq!(bus.functions.len(), 5);
        for f in &mut bus.functions[3..] {
            let mut cfg = [0u8; 256];
            f.config(0, &mut cfg, true);
            assert_eq!(&cfg[..4], &0x10521af4u32.to_le_bytes());
            assert_eq!(&cfg[0x6c..0x70], &136u32.to_le_bytes());
            assert_eq!(f.features(), VERSION_1);
            assert_eq!(f.queues.len(), 2);
        }
    }

    #[test]
    fn deferred_network_link_is_negotiated_and_acknowledged_once() {
        let dev = Devices::new(1 << 20, 7, false);
        let ram = dev.memory(&[0; 4]).unwrap();
        let mut dma = Dma {
            board: dev.board,
            ram: &ram,
            cache: &mut Cache::default(),
        };
        let mut f = Function::new(None, false);
        f.net = Some(Net::new([2, 1, 2, 3, 4, 5]).unwrap());
        f.defer_link = true;
        f.set_carrier(false);
        f.command = 6;
        f.driver_features = VERSION_1 | NET_STATUS | NET_MAC;
        f.mmio(&mut dma, 20, &mut [15], false).unwrap();
        let t = f.link_start.unwrap();
        assert!(!f.publish_link(t));
        let mut config = [0; 8];
        f.mmio(&mut dma, 0x2000, &mut config, true).unwrap();
        assert_eq!(config, [2, 1, 2, 3, 4, 5, 0, 0]);
        let generation = f.generation;
        assert!(f.publish_link(t + Duration::from_secs(1)));
        assert!(!f.publish_link(t + Duration::from_secs(2)));
        let mut observed_generation = [0];
        f.mmio(&mut dma, 21, &mut observed_generation, true)
            .unwrap();
        assert_eq!(observed_generation, [generation + 1]);
        f.mmio(&mut dma, 0x2000, &mut config, true).unwrap();
        assert_eq!(config[6], 1);
        assert!(f.interrupt());
        f.pending = true;
        for expected in [3, 0] {
            let mut isr = [0];
            f.mmio(&mut dma, 0x1000, &mut isr, true).unwrap();
            assert_eq!(isr, [expected]);
        }
        assert_eq!(f.link_acks, 1);
        assert!(!f.interrupt());
        f.mmio(&mut dma, 20, &mut [0], false).unwrap();
        assert!(!f.publish_link(t + Duration::from_secs(3)));
        f.driver_features = VERSION_1;
        f.mmio(&mut dma, 20, &mut [15], false).unwrap();
        assert_eq!(f.net.as_ref().unwrap().config[6], 1);
        assert!(f.link_start.is_none());
        assert!(!f.interrupt());
    }

    #[test]
    fn bar_sizing_status_negotiation_and_interrupt_ack() {
        let dev = Devices::new(1 << 20, 7, false);
        let ram = dev.memory(&[0; 4]).unwrap();
        let mut dma = Dma {
            board: dev.board,
            ram: &ram,
            cache: &mut Cache::default(),
        };
        let mut f = Function::new(None, false);
        f.config(32, &mut [255; 8], false);
        let mut bar = [0; 8];
        f.config(32, &mut bar, true);
        assert_eq!(u64::from_le_bytes(bar), BAR_MASK | 4);
        f.mmio(&mut dma, 20, &mut [11], false).unwrap();
        assert_eq!(f.status, 3);
        f.mmio(&mut dma, 8, &mut [1], false).unwrap();
        f.mmio(&mut dma, 12, &mut [1], false).unwrap();
        f.mmio(&mut dma, 20, &mut [11], false).unwrap();
        assert_eq!(f.status, 11);
        f.pending = true;
        for expected in [1, 0] {
            let mut isr = [0];
            f.mmio(&mut dma, 0x1000, &mut isr, true).unwrap();
            assert_eq!(isr, [expected]);
        }
        f.mmio(&mut dma, 20, &mut [0], false).unwrap();
        assert_eq!(f.driver_features, 0);
        assert!(f.mmio(&mut dma, 24, &mut [7], false).is_err());
    }
}
