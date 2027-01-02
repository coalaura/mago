//! Optional VMApple MMIO display. The pre-PCI Reims device speaks the
//! built-in AppleParavirtGPU protocol. Only the VP drives its ABI. Memory
//! callbacks borrow only validated runs from the fixed VMApple RAM allocation.
use super::super::{Access, Mmu};
use super::{Board, Cache, Distributor, PAGE, capture::Capture};
use anyhow::{Result, ensure};
use guestmem::GuestMemory;
use pvg::qemu::{abi::*, host_ops::ReimsVgpuHostOps};
use pvg::runtime::capture_trace;
use pvg::runtime::drain::{Arrival, Ring, arrival};
use pvg::runtime::host::{HostAction, HostActionKind, HostMemory, MemError};
use std::ffi::c_void;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

pub(super) const BOOT_SIZE: (u32, u32) = pvg::MAGO_BOOT_SIZE;
const GFX_IRQ: u32 = 32 + 0x11;
const IOSFC_IRQ: u32 = 32 + 0x10;

// Reims resolves the mapper handoff synchronously on the IOSurface
// producer MMIO write. Keep no reference to the running VP or its TLB.
#[derive(Default)]
struct Handoff {
    regs: Option<[u64; 4]>,
    tables: Option<([u64; 2], u64, u64)>,
    published: u64,
    register_reads: u64,
    kva_reads: u64,
    misses: u64,
}

const GPU_PAGE: usize = 1 << 14;

#[derive(Default)]
struct Mappings {
    // A run can be borrowed more than once. Never release the backing
    // allocation here: it belongs to GuestMemory, through device_destroy.
    live: std::collections::HashMap<(usize, usize), usize>,
    mapped: u64,
    released: u64,
    refused: u64,
    fragmented: u64,
    bad_release: u64,
}

struct Memory {
    maps: Mutex<Mappings>,
    handoff: Mutex<Handoff>,
    board: Board,
    ram: GuestMemory,
    start: Instant,
    dirty: Mutex<Vec<(u64, usize)>>,
    overflow: AtomicBool,
    wake: AtomicBool,
}

// SAFETY: the ABI copies the table at create. The boxed context stays at a
// fixed address through device_destroy. All callbacks share it immutably.
unsafe fn context<'a>(ctx: *mut c_void) -> &'a Memory {
    unsafe { &*ctx.cast::<Memory>() }
}
unsafe extern "C" fn read(ctx: *mut c_void, pa: u64, out: *mut u8, len: usize) -> i32 {
    let m = unsafe { context(ctx) };
    let Some(offset) = m.board.ram(pa, len) else {
        return -1;
    };
    if out.is_null() || len == 0 {
        return -1;
    }
    // Reims supplies a writable slice of exactly len bytes.
    let dst = unsafe { std::slice::from_raw_parts_mut(out, len) };
    if m.ram.read_at(offset, dst).is_ok() {
        0
    } else {
        -1
    }
}
unsafe extern "C" fn write(ctx: *mut c_void, pa: u64, src: *const u8, len: usize) -> i32 {
    let m = unsafe { context(ctx) };
    let Some(offset) = m.board.ram(pa, len) else {
        return -1;
    };
    if src.is_null() || len == 0 {
        return -1;
    }
    let Ok(mut dirty) = m.dirty.lock() else {
        return -1;
    };
    if dirty.len() >= 65536 {
        return -1;
    }
    let bytes = unsafe { std::slice::from_raw_parts(src, len) };
    dirty.push((pa, len));
    if m.ram.write_at(offset, bytes).is_ok() {
        0
    } else {
        -1
    }
}
// ARM64 Reims ABI v20. Allocation/SharedMem supplies a single fixed view
// on Windows and Unix. Do not copy fragmented pages into a bounce buffer:
// consumers require a live alias, including while a view is retained.
unsafe extern "C" fn map_pages(
    ctx: *mut c_void,
    gpas: *const u64,
    count: usize,
    out: *mut *mut c_void,
    failure: *mut pvg::qemu::host_ops::ReimsVgpuMapPagesFailure,
) -> i32 {
    if out.is_null() || ctx.is_null() {
        return -1;
    }
    unsafe {
        out.write(std::ptr::null_mut());
        if !failure.is_null() {
            failure.write(Default::default());
        }
    }
    let m = unsafe { context(ctx) };
    let Ok(mut maps) = m.maps.lock() else {
        return -1;
    };
    let run = (|| {
        if gpas.is_null()
            || count == 0
            || count > m.board.size / GPU_PAGE
            || maps.live.len() >= 65536
        {
            return None;
        }
        // Reims owns an array of count guest page addresses for this callback.
        let pages = unsafe { std::slice::from_raw_parts(gpas, count) };
        let len = count.checked_mul(GPU_PAGE)?;
        let offset = m.board.ram(pages[0], len)? as usize;
        if offset % GPU_PAGE != 0 {
            return None;
        }
        if !pages
            .iter()
            .enumerate()
            .all(|(i, &pa)| pa == pages[0] + (i * GPU_PAGE) as u64)
        {
            maps.fragmented += 1;
            return None;
        }
        let (base, size) = m.ram.full_mapping()?;
        if offset.checked_add(len)? > size {
            return None;
        }
        Some((unsafe { base.add(offset) }, len))
    })();
    let Some((ptr, len)) = run else {
        maps.refused += 1;
        if maps.refused.is_power_of_two() {
            eprintln!(
                "VMApple | PVG mapping refused count={} pages={} fragmented={}",
                maps.refused, count, maps.fragmented
            );
        }
        return -1;
    };
    *maps.live.entry((ptr as usize, len)).or_default() += 1;
    maps.mapped += 1;
    unsafe { out.write(ptr.cast()) };
    0
}

unsafe extern "C" fn unmap_pages(ctx: *mut c_void, ptr: *mut c_void, len: usize) {
    if ctx.is_null() {
        return;
    }
    let m = unsafe { context(ctx) };
    let Ok(mut maps) = m.maps.lock() else { return };
    let key = (ptr as usize, len);
    let Some(n) = maps.live.get_mut(&key) else {
        maps.bad_release += 1;
        return;
    };
    *n -= 1;
    if *n == 0 {
        maps.live.remove(&key);
    }
    maps.released += 1;
    // The ABI has no write flag. Conservatively invalidate all translated
    // code pages covered by this view on the VP, even for read-only users.
    if let Some((base, _)) = m.ram.full_mapping()
        && let Ok(mut dirty) = m.dirty.lock()
    {
        let pa = m.board.base + (key.0 - base as usize) as u64;
        if dirty.len() >= 65536 {
            // Fail the next service instead of silently resuming stale code.
            m.overflow.store(true, Ordering::Release);
        } else if dirty.last() != Some(&(pa, len)) {
            dirty.push((pa, len));
        }
    }
    m.wake.store(true, Ordering::Release);
}

// Reims can import the board's RAM as a Vulkan buffer on capable
// drivers. It caches the import process-wide. The single-VM native child
// must therefore keep that same backing alive until it exits. ROM and
// configuration pages in the larger allocation are never advertised.
unsafe extern "C" fn regions(
    ctx: *mut c_void,
    out: *mut pvg::runtime::guest_ram::GuestRamRegion,
    max: usize,
) -> i32 {
    static OWNER: std::sync::OnceLock<GuestMemory> = std::sync::OnceLock::new();
    if max == 0 {
        return 1;
    }
    if out.is_null() || ctx.is_null() {
        return -1;
    }
    let m = unsafe { context(ctx) };
    let Some((ptr, len)) = m.ram.full_mapping() else {
        return -1;
    };
    if len < m.board.size || OWNER.get_or_init(|| m.ram.clone()).full_mapping() != Some((ptr, len))
    {
        return -1;
    }
    unsafe {
        out.write(pvg::runtime::guest_ram::GuestRamRegion {
            gpa_base: m.board.base,
            host_va: ptr as u64,
            len: m.board.size as u64,
        })
    };
    1
}

unsafe extern "C" fn xreg(ctx: *mut c_void, index: u32, out: *mut u64) -> i32 {
    let m = unsafe { context(ctx) };
    let Ok(mut h) = m.handoff.lock() else {
        return -1;
    };
    let slot = match index {
        19 => 0,
        20 => 1,
        21 => 2,
        22 => 3,
        _ => {
            h.misses += 1;
            return -1;
        }
    };
    let Some(regs) = h.regs else {
        h.misses += 1;
        return -2;
    };
    if out.is_null() {
        return -1;
    }
    unsafe { out.write(regs[slot]) };
    h.register_reads += 1;
    0
}

unsafe extern "C" fn kva(ctx: *mut c_void, mut va: u64, out: *mut u8, len: usize) -> i32 {
    let m = unsafe { context(ctx) };
    let Ok(mut h) = m.handoff.lock() else {
        return -1;
    };
    let Some((ttbr, tcr, sctlr)) = h.tables else {
        capture_trace::kva_miss("no_publisher", len);
        h.misses += 1;
        return -2;
    };
    if out.is_null()
        || len == 0
        || len > 1 << 20
        || va >> 48 != 0xffff
        || va.checked_add(len as u64).is_none()
    {
        capture_trace::kva_miss("range", len);
        h.misses += 1;
        return -1;
    }
    let mmu = Mmu {
        board: m.board,
        ttbr,
        tcr,
        sctlr,
        ..Default::default()
    };
    // SAFETY: Reims provides a writable buffer for this synchronous read.
    let mut dst = unsafe { std::slice::from_raw_parts_mut(out, len) };
    while !dst.is_empty() {
        let n = dst.len().min((PAGE - va % PAGE) as usize);
        let Ok(pa) = mmu.walk(&m.ram, va, false, Access::Read) else {
            capture_trace::kva_miss("walk", len);
            h.misses += 1;
            return -1;
        };
        let Some(off) = m.board.ram(pa, n) else {
            capture_trace::kva_miss("outside_ram", len);
            h.misses += 1;
            return -1;
        };
        if m.ram.read_at(off, &mut dst[..n]).is_err() {
            capture_trace::kva_miss("read", len);
            h.misses += 1;
            return -1;
        }
        va += n as u64;
        dst = &mut dst[n..];
    }
    h.kva_reads += 1;
    0
}

unsafe extern "C" fn clock(ctx: *mut c_void) -> u64 {
    unsafe { context(ctx) }.start.elapsed().as_nanos() as u64
}
unsafe extern "C" fn wake(ctx: *mut c_void) {
    unsafe { context(ctx) }.wake.store(true, Ordering::Release);
}
unsafe extern "C" fn is_ram(ctx: *mut c_void, pa: u64) -> i32 {
    i32::from(unsafe { context(ctx) }.board.ram(pa, 1).is_some())
}

// The observer follows the ABI's root FIFO, never a guest-supplied host pointer.
// Use the pinned decoder for wrapping, packet lengths and stamp waits.
struct Observer<'a>(&'a Memory);
impl HostMemory for Observer<'_> {
    fn read_gpa(&self, pa: u64, b: &mut [u8]) -> Result<(), MemError> {
        let off = self.0.board.ram(pa, b.len()).ok_or(MemError::Unmapped)?;
        self.0.ram.read_at(off, b).map_err(|_| MemError::Unmapped)
    }
    fn write_gpa(&mut self, _: u64, _: &[u8]) -> Result<(), MemError> {
        Err(MemError::BadArgs)
    }
}

#[derive(Default)]
struct Fifo {
    base: u64,
    start: u32,
    len: u32,
    tail: u32,
    head: u32,
    kicks: u64,
    decoded: u64,
    progress: u64,
    faults: u64,
    stamp_writes: u64,
    expected: Option<u32>,
    last_stamp: u32,
    info_page: Option<u64>,
    info_nonempty: bool,
    updates: u64,
    denied: u64,
    pending: bool,
}

impl Fifo {
    fn register(&mut self, off: u64, value: u32) {
        match off {
            0x1030 => self.base = u64::from(value) << 14,
            0x1004 => self.len = value,
            0x1010 => self.start = value,
            0x1008 => {
                self.tail = value;
                self.pending = true;
                self.kicks += 1;
            }
            0x1000 | 0x1024 => self.pending = true,
            _ => return,
        }
        if self.kicks <= 24 {
            eprintln!("VMApple | PVG register off={off:#x} value={value:#x}");
        }
    }

    fn readback(&mut self, mem: &Memory) {
        if self.expected.is_none() {
            return;
        }
        if let Some(off) = mem.board.ram(self.base, 4) {
            let mut word = [0; 4];
            if mem.ram.read_at(off, &mut word).is_ok() {
                let stamp = u32::from_le_bytes(word);
                if stamp != self.last_stamp {
                    self.last_stamp = stamp;
                    self.stamp_writes += 1;
                }
            }
        }
        if !self.info_nonempty
            && let Some(off) = self.info_page
        {
            let mut pairs = [0; 64];
            self.info_nonempty =
                mem.ram.read_at(off, &mut pairs).is_ok() && pairs.iter().any(|b| *b != 0);
        }
    }

    fn trace(&mut self, mem: &Memory, head: u32) {
        // Count only packets the real backend consumed. A tail advance or a
        // drain call is insufficient. Guest is paused during this snapshot.
        let mut cursor = self.head;
        self.head = head;
        self.pending = head != self.tail;
        if head == cursor {
            return;
        }
        self.progress += 1;
        if self.decoded >= 64 || self.faults >= 8 {
            return;
        }
        let capacity = self.len.saturating_sub(self.start);
        if capacity == 0
            || capacity > 16 << 20
            || mem.board.ram(self.base, self.len as usize).is_none()
        {
            self.faults += 1;
            return;
        }
        let ring = Ring::Root {
            base_gpa: self.base + u64::from(self.start),
            capacity,
        };
        while cursor != head && self.decoded < 64 {
            match arrival(&ring, &Observer(mem), cursor, head) {
                Arrival::Packet(p) => {
                    self.decoded += 1;
                    self.expected = Some(p.completion_stamp);
                    if matches!(p.opcode, 0x3a | 0x2d) {
                        use pvg::protocol::fifo::{DeviceInfoForm, decode_device_info};
                        let form = if p.opcode == 0x3a {
                            DeviceInfoForm::WithKeyLimit
                        } else {
                            DeviceInfoForm::WithoutKeyLimit
                        };
                        self.info_page = decode_device_info(form, &p.payload)
                            .ok()
                            .and_then(|q| mem.board.ram(u64::from(q.reply_pfn) << 14, GPU_PAGE));
                        self.info_nonempty = false;
                    }
                    eprintln!(
                        "VMApple | PVG consumed opcode={:#x} bytes={} waits={} completion={:#x} next={:#x}",
                        p.opcode,
                        p.total_size,
                        p.stamp_count(),
                        p.completion_stamp,
                        p.next_head
                    );
                    cursor = p.next_head;
                }
                _ => {
                    self.faults += 1;
                    break;
                }
            }
        }
    }
}

// Independent of poll/VBL timing. Zero preserves full-rate host capture.
fn presentation_hz(value: &str) -> Result<u32> {
    let hz = if value.is_empty() {
        0
    } else {
        value.parse::<u32>()?
    };
    ensure!(hz <= 120, "MAGO_PVG_PRESENT_HZ must be 0..120");
    Ok(hz)
}

fn refresh_period(hz: u32) -> Result<Duration> {
    let hz = if hz == 0 { 60 } else { hz };
    ensure!((5..=120).contains(&hz), "PVG refresh rate out of range");
    Ok(Duration::from_nanos(1_000_000_000 / u64::from(hz)))
}

#[derive(Default)]
struct Output {
    back: Vec<u8>,
    unchanged: u64,
    copies: u64,
    no_viewer: u64,
    doorbells: u64,
    fault_reads: u64,
    width: u64,
    height: u64,
    ticks: u64,
    wakeups: u64,
    wake_only: u64,
    late: u64,
    max_late_us: u64,
    poll_us: u64,
    drain_us: u64,
    copy_us: u64,
    peak_drain_us: u64,
    service_us: u64,
    max_service_us: u64,
    burst: u64,
    early: u64,
    product: u64,
    firmware: u64,
}

pub(super) struct Display {
    out: Output,
    present_hz: u32,
    period: Duration,
    next_report: Instant,
    fifo: Fifo,
    id: u64,
    mem: Box<Memory>,
    next: Instant,
    next_early: Instant,
    pub negotiated: u32,
    pub scans: u64,
    irqs: [u64; 2],
    failed: u64,
    drains: u64,
}
impl Drop for Display {
    fn drop(&mut self) {
        // No detached worker uses the context after destruction.
        unsafe {
            reims_vgpu_qemu_device_destroy(self.id);
        }
    }
}
impl Display {
    pub fn new(board: Board, ram: &GuestMemory) -> Result<Self> {
        if std::env::var_os("MAGO_ARM64_CAPTURE").is_some_and(|p| !p.is_empty()) {
            capture_trace::enable();
        }
        let present_hz =
            presentation_hz(&std::env::var("MAGO_PVG_PRESENT_HZ").unwrap_or_default())?;
        let hz = std::env::var("MAGO_ARM64_PVG_HZ").unwrap_or_default();
        let period = refresh_period(if hz.is_empty() { 0 } else { hz.parse()? })?;
        let mem = Box::new(Memory {
            maps: Mutex::default(),
            handoff: Mutex::default(),
            board,
            ram: ram.clone(),
            start: Instant::now(),
            dirty: Mutex::default(),
            overflow: AtomicBool::new(false),
            wake: AtomicBool::new(false),
        });
        let abi_version = REIMS_VGPU_QEMU_ABI_VERSION;
        // The remaining ABI fields are optional callbacks or integer flags.
        let ops = ReimsVgpuHostOps {
            abi_version,
            struct_size: size_of::<ReimsVgpuHostOps>() as u32,
            ctx: std::ptr::from_ref(&*mem).cast_mut().cast(),
            guest_ram_regions: Some(regions),
            map_pages: Some(map_pages),
            unmap_pages: Some(unmap_pages),
            read_gpa: Some(read),
            read_xreg: Some(xreg),
            read_kva: Some(kva),
            write_gpa: Some(write),
            mono_ns: Some(clock),
            schedule_bh: Some(wake),
            notify_actions: Some(wake),
            is_ram_gpa: Some(is_ram),
            ..unsafe { std::mem::zeroed() }
        };
        let info = ReimsVgpuQemuCreateInfo {
            abi_version,
            struct_size: size_of::<ReimsVgpuQemuCreateInfo>() as u32,
            host_ops: &ops,
            guest_page_shift: 14,
        };
        let mut dev = ReimsVgpuQemuDevice {
            abi_version: 0,
            struct_size: 0,
            handle: 0,
        };
        ensure!(
            unsafe { reims_vgpu_qemu_device_create(&info, &mut dev) } == 0 && dev.handle != 0,
            "PVG device creation failed"
        );
        eprintln!("VMApple | PVG Reims ABI={abi_version} backend=Vulkan guest_page_shift=14");
        let display = Self {
            present_hz,
            period,
            next_report: Instant::now() + Duration::from_secs(30),
            out: Output::default(),
            fifo: Fifo::default(),
            id: dev.handle,
            mem,
            next: Instant::now(),
            next_early: Instant::now(),
            negotiated: 0,
            scans: 0,
            irqs: [0; 2],
            failed: 0,
            drains: 0,
        };
        ensure!(
            pvg::mago_budget(display.id, present_hz),
            "PVG presentation setup failed"
        );
        Ok(display)
    }
    fn invalidate(&mut self, cache: &mut Cache) -> Result<()> {
        ensure!(
            !self.mem.overflow.load(Ordering::Acquire),
            "PVG invalidation backlog exceeded"
        );
        let mut ranges = self
            .mem
            .dirty
            .lock()
            .map_err(|_| anyhow::anyhow!("PVG dirty list unavailable"))?;
        for (pa, len) in ranges.drain(..) {
            for page in pa / PAGE..=(pa + len as u64 - 1) / PAGE {
                cache.written(page * PAGE);
            }
        }
        Ok(())
    }
    pub fn mapper_publish(
        &mut self,
        regs: &[u64; 32],
        mmu: &Mmu,
        buf: &mut [u8],
        cache: &mut Cache,
    ) -> Result<()> {
        let (seq, reads, kva, misses) = {
            let mut h = self
                .mem
                .handoff
                .lock()
                .map_err(|_| anyhow::anyhow!("PVG mapper unavailable"))?;
            h.regs = Some([regs[19], regs[20], regs[21], regs[22]]);
            h.tables = Some((mmu.ttbr, mmu.tcr, mmu.sctlr));
            h.published += 1;
            (h.published, h.register_reads, h.kva_reads, h.misses)
        };
        let _publication = capture_trace::publish(seq, regs, buf);
        let status = self.access(false, 0x1018, buf, false, cache);
        let mut h = self
            .mem
            .handoff
            .lock()
            .map_err(|_| anyhow::anyhow!("PVG mapper unavailable"))?;
        h.regs = None;
        h.tables = None;
        let delta = (
            h.register_reads - reads,
            h.kva_reads - kva,
            h.misses - misses,
        );
        drop(h);
        capture_trace::complete(status.is_ok(), delta.0, delta.1, delta.2);
        status
    }
    pub fn access(
        &mut self,
        gfx: bool,
        off: u64,
        buf: &mut [u8],
        load: bool,
        cache: &mut Cache,
    ) -> Result<()> {
        let size = buf.len() as u32;
        let mut bytes = [0; 8];
        bytes[..buf.len()].copy_from_slice(buf);
        let mut val = u64::from_le_bytes(bytes);
        // Handle remains live, offsets are relative to one MMIO window.
        let rc = unsafe {
            match (gfx, load) {
                (true, true) => reims_vgpu_qemu_gfx_read(self.id, off, size, &mut val),
                (false, true) => reims_vgpu_qemu_iosfc_read(self.id, off, size, &mut val),
                (true, false) => reims_vgpu_qemu_gfx_write(self.id, off, val, size),
                (false, false) => reims_vgpu_qemu_iosfc_write(self.id, off, val, size),
            }
        };
        ensure!(rc == 0, "PVG MMIO failed offset={off:#x} status={rc}");
        if gfx && !load {
            self.fifo.register(off, val as u32);
            self.out.doorbells += u64::from(off == 0x1020);
        }
        if load {
            buf.copy_from_slice(&val.to_le_bytes()[..buf.len()]);
            if gfx && off == 0x102c && val != 0 {
                self.out.fault_reads += 1;
            }
            if gfx && off == 0x1034 {
                self.negotiated = val as u32;
            }
        } else {
            self.mem.wake.store(true, Ordering::Release);
        }
        self.invalidate(cache)
    }
    pub fn service(
        &mut self,
        cache: &mut Cache,
        dist: &Distributor,
        mut capture: Option<&mut Capture>,
    ) -> Result<bool> {
        let now = Instant::now();
        let tick = now >= self.next;
        let wake = self.mem.wake.swap(false, Ordering::AcqRel);
        if !tick && !wake {
            return Ok(false);
        }
        let pulses = self.irqs[0] + self.irqs[1];
        self.out.wakeups += u64::from(wake);
        self.out.wake_only += u64::from(wake && !tick);
        if tick {
            let late = now.saturating_duration_since(self.next);
            self.out.late += u64::from(late >= self.period);
            self.out.max_late_us = self.out.max_late_us.max(late.as_micros() as u64);
            // Pace display polls only. FIFO doorbells and completion
            // interrupts remain immediate, even with a slow virtual CPU.
            self.next = now + self.period;
            self.out.ticks += 1;
            if now >= self.next_report {
                self.next_report = now + Duration::from_secs(30);
                self.report_display();
            }
            let poll = Instant::now();
            ensure!(
                unsafe { reims_vgpu_qemu_device_poll(self.id) } == 0,
                "PVG poll failed"
            );
            self.out.poll_us += poll.elapsed().as_micros() as u64;
        }
        let drain = Instant::now();
        ensure!(
            unsafe { reims_vgpu_qemu_device_drain(self.id) } == 0,
            "PVG drain failed"
        );
        let us = drain.elapsed().as_micros() as u64;
        self.out.drain_us += us;
        self.out.peak_drain_us = self.out.peak_drain_us.max(us);
        self.drains += 1;
        if self.fifo.pending {
            let mut head = 0;
            ensure!(
                unsafe { reims_vgpu_qemu_gfx_read(self.id, 0x100c, 4, &mut head) } == 0,
                "PVG FIFO consumer unavailable"
            );
            self.fifo.trace(&self.mem, head as u32);
            if wake && self.fifo.kicks <= 24 {
                eprintln!(
                    "VMApple | PVG drain base={:#x} start={} len={} producer={} consumer={}",
                    self.fifo.base, self.fifo.start, self.fifo.len, self.fifo.tail, head
                );
            }
        }
        self.fifo.readback(&self.mem);
        let mut irq = false;
        for _ in 0..256 {
            let mut action = HostAction::default();
            let rc = unsafe { reims_vgpu_qemu_device_pop_action(self.id, &mut action) };
            if rc == REIMS_VGPU_QEMU_EMPTY {
                break;
            }
            ensure!(rc == 0, "PVG action status={rc}");
            match action.kind {
                HostActionKind::IrqGfxPulse | HostActionKind::IrqIosfcPulse => {
                    let surface = action.kind == HostActionKind::IrqIosfcPulse;
                    let line = if surface { IOSFC_IRQ } else { GFX_IRQ };
                    self.irqs[surface as usize] += 1;
                    // Latch the event in GICD_ISPENDR even for a level-configured
                    // SPI. A high-low transition between VP polls can be lost.
                    let pending = self.mem.board.gicd + 0x200 + 4 * u64::from(line / 32);
                    ensure!(
                        dist.write(pending, &(1u32 << (line % 32)).to_le_bytes(), |_| {}),
                        "PVG interrupt outside GIC"
                    );
                    irq = true;
                }
                HostActionKind::ScanoutUpdate => {
                    self.fifo.updates += 1;
                    // The CPU scanout copy also acknowledges a present. Skipping
                    // it without --watch/--capture-dir can stall all child FIFOs.
                    self.present(capture.as_deref_mut(), action);
                }
                _ => {}
            }
        }
        // An early framebuffer may change through RAM writes without a
        // new compositor action. Ask Reims which mapping currently owns it.
        if now >= self.next_early
            && let Some(video) = capture
        {
            self.next_early = now + Duration::from_millis(200);
            let (mut kind, mut id, mut w, mut h, mut generation) = (0, 0, 0, 0, 0);
            let status = unsafe {
                reims_vgpu_qemu_console_feed(
                    self.id,
                    &mut kind,
                    &mut id,
                    &mut w,
                    &mut h,
                    &mut generation,
                )
            };
            if status == 0 {
                match kind {
                    0 => self.out.firmware += 1,
                    1 => {
                        self.out.early += 1;
                        self.present(Some(video), HostAction::scanout_gen(id, w, h, generation));
                    }
                    2 => self.out.product += 1,
                    _ => {}
                }
            }
        }
        self.invalidate(cache)?;
        let us = now.elapsed().as_micros() as u64;
        self.out.service_us += us;
        self.out.max_service_us = self.out.max_service_us.max(us);
        self.out.burst = self.out.burst.max(self.irqs[0] + self.irqs[1] - pulses);
        Ok(irq)
    }
    fn present(&mut self, video: Option<&mut Capture>, a: HostAction) {
        let mut allow = 0;
        if unsafe { reims_vgpu_qemu_scanout_may_paint(self.id, a.a0 as u32, &mut allow) } != 0
            || allow == 0
        {
            self.fifo.denied += 1;
            return;
        }
        let (w, h) = (a.a1, a.a2);
        if !(1..=8192).contains(&w) || !(1..=8192).contains(&h) || w * h > 8_388_608 {
            self.failed += 1;
            return;
        }
        let o = &mut self.out;
        o.width = w;
        o.height = h;
        o.copies += 1;
        o.no_viewer += u64::from(video.is_none());
        let copy = Instant::now();
        o.back.resize((w * h * 4) as usize, 0);
        let rc = unsafe {
            reims_vgpu_qemu_scanout_copy(
                self.id,
                a.a0 as u32,
                o.back.as_mut_ptr(),
                (4 * w) as u32,
                w as u32,
                h as u32,
                a.a3 as u32,
            )
        };
        o.copy_us += copy.elapsed().as_micros() as u64;
        if rc == 0 {
            self.scans += 1;
            if let Some(video) = video {
                o.back = video.present(w as usize, h as usize, std::mem::take(&mut o.back));
            }
        } else if rc == REIMS_VGPU_QEMU_EMPTY {
            o.unchanged += 1;
        } else {
            self.failed += 1;
        }
    }

    pub(super) fn service_us(&self) -> u64 {
        self.out.service_us
    }

    fn report_display(&self) {
        let o = &self.out;
        eprintln!(
            "VMApple | TSS58 graphics poll_us={} drain_us={} copy_us={} peak_drain_us={} drains={} copies={}",
            o.poll_us, o.drain_us, o.copy_us, o.peak_drain_us, self.drains, o.copies
        );
        let hz = 1_000_000_000 / self.period.as_nanos();
        eprintln!(
            "VMApple | TSS57 pacing ticks={} wakes={} wake_only={} late={} max_late_us={} service_us={} max_service_us={} burst={}",
            o.ticks,
            o.wakeups,
            o.wake_only,
            o.late,
            o.max_late_us,
            o.service_us,
            o.max_service_us,
            o.burst
        );
        eprintln!(
            "VMApple | tss57_pulses gfx={} surface={} paints={} period_us={}",
            self.irqs[0],
            self.irqs[1],
            self.scans,
            self.period.as_micros()
        );
        eprintln!(
            "VMApple | PVG pacing hz={hz} ticks={} doorbells={} fault_reads={} firmware={} early={} product={}",
            o.ticks, o.doorbells, o.fault_reads, o.firmware, o.early, o.product
        );
        eprintln!(
            "VMApple | PVG copy calls={} unchanged={} painted={} failed={} denied={} headless={} width={} height={}",
            o.copies,
            o.unchanged,
            self.scans,
            self.failed,
            self.fifo.denied,
            o.no_viewer,
            o.width,
            o.height
        );
        if let Some(d) = pvg::mago_display(self.id) {
            let [deferred, replaced, flushed, fallback, pending] = d.budget;
            eprintln!(
                "VMApple | TSS62 budget hz={} deferred={deferred} replaced={replaced} flushed={flushed} fallback={fallback} pending={pending} epochs={} painted={}",
                self.present_hz, d.epochs, self.scans
            );
            eprintln!(
                "VMApple | PVG state online={} channels={} mappings={} epochs={} boundary={} retained={} unpainted={} held={}",
                d.online,
                d.channels,
                d.mappings,
                d.epochs,
                d.boundary,
                d.retained,
                d.unpainted,
                d.held
            );
        }
        let [
            black,
            present,
            mapper,
            vulkan,
            display,
            channel,
            draw,
            other,
        ] = pvg::observe::sink::mago_categories();
        eprintln!(
            "VMApple | PVG categories black={black} present={present} mapper={mapper} vulkan={vulkan} display={display} channel={channel} draw={draw} other={other}"
        );
    }

    pub fn report(&self) {
        self.report_display();
        if let Ok(h) = self.mem.handoff.lock() {
            eprintln!(
                "VMApple | PVG mapper published={} register_reads={} kva_reads={} misses={}",
                h.published, h.register_reads, h.kva_reads, h.misses
            );
        }
        let [map, stamp, device, other] = pvg::observe::sink::mago_refusals();
        eprintln!(
            "VMApple | PVG events mapping={map} stamp={stamp} device_info={device} other={other}"
        );
        let q = &self.fifo;
        if let Ok(m) = self.mem.maps.lock() {
            eprintln!(
                "VMApple | PVG mapping mapped={} released={} refused={} fragmented={} bad_release={} root_stamp={} expected={} info_nonempty={}",
                m.mapped,
                m.released,
                m.refused,
                m.fragmented,
                m.bad_release,
                q.last_stamp,
                q.expected.unwrap_or_default(),
                q.info_nonempty
            );
        }
        eprintln!(
            "VMApple | PVG FIFO kicks={} advances={} sampled={} decode_errors={} producer={} consumer={} stamp_writes={} updates={} denied={}",
            q.kicks,
            q.progress,
            q.decoded,
            q.faults,
            q.tail,
            q.head,
            q.stamp_writes,
            q.updates,
            q.denied
        );
        eprintln!(
            "VMApple | PVG drains={} gfx_irq={} iosfc_irq={} painted={} failed={}",
            self.drains, self.irqs[0], self.irqs[1], self.scans, self.failed
        );
    }
}

// Exercise the real device through MMIO, independently of any disk image.
pub fn check_pvg() -> Result<()> {
    use sparse_mmap::alloc::{Allocation, SharedMem};
    let board = Board::apple(16 << 20);
    let ram = GuestMemory::new(
        "PVG probe",
        SharedMem::new(Allocation::new(board.allocation())?),
    );
    let mut display = Display::new(board, &ram)?;
    let mut cache = Cache::default();
    let dist = Distributor::new(
        board.gicd,
        memory_range::MemoryRange::new(board.gicr..board.gicr + 0x20000),
        288,
    )?;
    let pfn = (board.base >> 14) as u32;
    // Guest FIFO header, CmdDeviceInfo key limit, capacity and reply PFN.
    let packet = [0x3au32, 24, 0x700, 128, 512, pfn + 8];
    let bytes = packet.map(u32::to_le_bytes);
    ram.write_at(GPU_PAGE as u64, bytes.as_flattened())?;
    for (offset, value) in [
        (0x1034, 252u32),
        (0x1030, pfn),
        (0x1004, 65536),
        (0x1010, 16384),
        (0x1000, 1),
        (0x1008, 24),
    ] {
        display.access(true, offset, &mut value.to_le_bytes(), false, &mut cache)?;
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        display.service(&mut cache, &dist, None)?;
        if display.fifo.last_stamp == 0x700 && display.fifo.info_nonempty && display.irqs[0] != 0 {
            break;
        }
        if Instant::now() >= deadline {
            display.report();
            anyhow::bail!("PVG DeviceInfo writeback or interrupt missing");
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    // Check an actual RAM-backed frame at the advertised mode. Probe both
    // corners to detect wrong pitch, truncated mappings and channel swaps.
    let (w, h) = BOOT_SIZE;
    let stride = w * 4;
    let len = stride * h;
    let offset = 2u64 << 20;
    let mut fb = vec![0; len as usize];
    ram.write_at(offset, &[1, 2, 3, 255])?;
    ram.write_at(offset + u64::from(len) - 4, &[4, 5, 6, 255])?;
    display.access(
        true,
        0x1210,
        &mut (board.base + offset).to_le_bytes(),
        false,
        &mut cache,
    )?;
    display.access(true, 0x1228, &mut stride.to_le_bytes(), false, &mut cache)?;
    let rc = unsafe { reims_vgpu_qemu_efi_console_copy(display.id, fb.as_mut_ptr(), stride, w, h) };
    ensure!(
        rc == 0 && fb[..3] == [1, 2, 3] && fb[fb.len() - 4..fb.len() - 1] == [4, 5, 6],
        "PVG EFI readback failed (status={rc})"
    );
    eprintln!("VMApple | PVG probe EFI_readback=true width={w} height={h}");
    display.report();
    eprintln!("VMApple | PVG probe DeviceInfo=true stamp=0x700 irq=true");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn presentation_budget_is_opt_in() {
        for (value, expected) in [("", 0), ("0", 0), ("5", 5), ("120", 120)] {
            assert_eq!(presentation_hz(value).unwrap(), expected);
        }
        for value in ["121", "-1", "bad"] {
            assert!(presentation_hz(value).is_err());
        }
    }

    #[test]
    fn bounded_display_polling() {
        assert_eq!(refresh_period(0).unwrap(), refresh_period(60).unwrap());
        assert_eq!(refresh_period(12).unwrap().as_micros(), 83333);
        assert!(refresh_period(4).is_err());
        assert!(refresh_period(121).is_err());
    }
    #[test]
    fn gpa_callbacks_stay_inside_ram() {
        let board = Board::apple(65536);
        let mem = Memory {
            maps: Mutex::default(),
            handoff: Mutex::default(),
            board,
            ram: GuestMemory::allocate(board.size),
            start: Instant::now(),
            dirty: Mutex::default(),
            overflow: AtomicBool::new(false),
            wake: AtomicBool::new(false),
        };
        let ctx = std::ptr::from_ref(&mem).cast_mut().cast();
        let mut output = 0;
        assert_eq!(unsafe { xreg(ctx, 19, &mut output) }, -2);
        mem.handoff.lock().unwrap().regs = Some([1, 2, 3, 4]);
        for reg in 19..=22 {
            assert_eq!(unsafe { xreg(ctx, reg, &mut output) }, 0);
            assert_eq!(output, u64::from(reg - 18));
        }
        assert_eq!(unsafe { xreg(ctx, 30, &mut output) }, -1);
        let data = [14, 2, 6, 9];
        let mut copy = [0; 4];
        unsafe {
            assert_eq!(write(ctx, board.base + 4094, data.as_ptr(), 4), 0);
            assert_eq!(read(ctx, board.base + 4094, copy.as_mut_ptr(), 4), 0);
            assert_eq!(write(ctx, board.base - 1, data.as_ptr(), 4), -1);
            assert_eq!(read(ctx, board.base + 65534, copy.as_mut_ptr(), 4), -1);
        }
        assert_eq!(data, copy);
        assert_eq!(*mem.dirty.lock().unwrap(), [(board.base + 4094, 4)]);
    }

    #[test]
    #[ignore = "requires a Vulkan ICD"]
    fn device_info_round_trip() {
        check_pvg().unwrap();
    }

    #[test]
    fn ram_runs_alias_and_release_only_exact_views() {
        let board = Board::apple(4 * GPU_PAGE);
        let mem = Memory {
            handoff: Mutex::default(),
            maps: Mutex::default(),
            board,
            ram: GuestMemory::allocate(board.allocation()),
            start: Instant::now(),
            dirty: Mutex::default(),
            overflow: AtomicBool::new(false),
            wake: AtomicBool::new(false),
        };
        let ctx = std::ptr::from_ref(&mem).cast_mut().cast();
        let base = board.base;
        let mut ptr = std::ptr::null_mut();
        let page = GPU_PAGE as u64;
        unsafe {
            for list in [
                &[base + 1][..],
                &[base + page * 4],
                &[base, base + page * 2],
                &[base, base],
                &[u64::MAX],
                &[],
            ] {
                assert_ne!(
                    map_pages(
                        ctx,
                        list.as_ptr(),
                        list.len(),
                        &mut ptr,
                        std::ptr::null_mut()
                    ),
                    0
                );
                assert!(ptr.is_null());
            }
            let pages = [base + page, base + 2 * page];
            for _ in 0..2 {
                assert_eq!(
                    map_pages(ctx, pages.as_ptr(), 2, &mut ptr, std::ptr::null_mut()),
                    0
                );
            }
            let x = ptr.cast::<u8>().add(GPU_PAGE - 1);
            x.write(9);
            x.add(1).write(7);
            let mut pair = [0; 2];
            mem.ram.read_at(2 * page - 1, &mut pair).unwrap();
            assert_eq!(pair, [9, 7]);
            unmap_pages(ctx, ptr, GPU_PAGE);
            unmap_pages(ctx, ptr, 2 * GPU_PAGE);
            assert!(!mem.maps.lock().unwrap().live.is_empty());
            unmap_pages(ctx, ptr, 2 * GPU_PAGE);
        }
        let m = mem.maps.lock().unwrap();
        assert!(m.live.is_empty());
        assert_eq!((m.mapped, m.released, m.bad_release), (2, 2, 1));
        assert_eq!(*mem.dirty.lock().unwrap(), [(base + page, 2 * GPU_PAGE)]);
    }

    #[test]
    fn fifo_observes_consumed_commands_only() {
        let board = Board::apple(65536);
        let mem = Memory {
            maps: Mutex::default(),
            handoff: Mutex::default(),
            board,
            ram: GuestMemory::allocate(board.size),
            start: Instant::now(),
            dirty: Mutex::default(),
            overflow: AtomicBool::new(false),
            wake: AtomicBool::new(false),
        };
        let mut fifo = Fifo::default();
        for (off, val) in [
            (0x1030, (board.base >> 14) as u32),
            (0x1010, 16384),
            (0x1004, 32768),
            (0x1008, 12),
        ] {
            fifo.register(off, val)
        }
        mem.ram
            .write_at(16384, &[1, 0, 0, 0, 12, 0, 0, 0, 2, 0, 0, 0])
            .unwrap();
        fifo.trace(&mem, 0);
        assert!(fifo.pending);
        assert_eq!(fifo.decoded, 0);
        fifo.trace(&mem, 12);
        assert!(!fifo.pending);
        assert_eq!(fifo.decoded, 1);
        assert_eq!(fifo.faults, 0);
    }

    #[test]
    #[ignore = "requires a Vulkan ICD"]
    fn negotiate_vmapple() {
        let board = Board::apple(16 << 20);
        let mut display = Display::new(board, &GuestMemory::allocate(board.size)).unwrap();
        let mut cache = Cache::default();
        let mut word = 252u32.to_le_bytes();
        display
            .access(true, 0x1034, &mut word, false, &mut cache)
            .unwrap();
        display
            .access(true, 0x1034, &mut word, true, &mut cache)
            .unwrap();
        assert_eq!(u32::from_le_bytes(word), 62);
        assert_eq!(display.negotiated, 62);
    }
}
