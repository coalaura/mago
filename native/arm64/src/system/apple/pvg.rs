//! Optional VMApple MMIO display. The pre-PCI Reims device speaks the
//! built-in AppleParavirtGPU protocol. Only the VP drives its ABI. Memory
//! callbacks copy through GuestMemory and never export host pointers to RAM.
use super::super::{Access, Mmu};
use super::{Board, Cache, Distributor, PAGE, capture::Capture};
use anyhow::{Result, ensure};
use guestmem::GuestMemory;
use pvg::qemu::{abi::*, host_ops::ReimsVgpuHostOps};
use pvg::runtime::drain::{Arrival, Ring, arrival};
use pvg::runtime::host::{HostAction, HostActionKind, HostMemory, MemError};
use std::ffi::c_void;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

const GFX_IRQ: u32 = 32 + 0x11;
const IOSFC_IRQ: u32 = 32 + 0x10;

// Reims resolves the mapper handoff synchronously on the IOSurface
// producer MMIO write. Keep no reference to the running VP or its TLB.
#[derive(Default)]
struct Handoff {
    regs: Option<[u64; 3]>,
    tables: Option<([u64; 2], u64, u64)>,
    published: u64,
    register_reads: u64,
    kva_reads: u64,
    misses: u64,
}

struct Memory {
    handoff: Mutex<Handoff>,
    board: Board,
    ram: GuestMemory,
    start: Instant,
    dirty: Mutex<Vec<(u64, usize)>>,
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
unsafe extern "C" fn xreg(ctx: *mut c_void, index: u32, out: *mut u64) -> i32 {
    let m = unsafe { context(ctx) };
    let Ok(mut h) = m.handoff.lock() else {
        return -1;
    };
    let slot = match index {
        19 => 0,
        21 => 1,
        22 => 2,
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
        h.misses += 1;
        return -2;
    };
    if out.is_null()
        || len == 0
        || len > 1 << 20
        || va >> 48 != 0xffff
        || va.checked_add(len as u64).is_none()
    {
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
        let Some(off) = mmu
            .walk(&m.ram, va, false, Access::Read)
            .ok()
            .and_then(|pa| m.board.ram(pa, n))
        else {
            h.misses += 1;
            return -1;
        };
        if m.ram.read_at(off, &mut dst[..n]).is_err() {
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

pub(super) struct Display {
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
        let mem = Box::new(Memory {
            handoff: Mutex::default(),
            board,
            ram: ram.clone(),
            start: Instant::now(),
            dirty: Mutex::default(),
            wake: AtomicBool::new(false),
        });
        let abi_version = REIMS_VGPU_QEMU_ABI_VERSION;
        // The remaining ABI fields are optional callbacks or integer flags.
        let ops = ReimsVgpuHostOps {
            abi_version,
            struct_size: size_of::<ReimsVgpuHostOps>() as u32,
            ctx: std::ptr::from_ref(&*mem).cast_mut().cast(),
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
        Ok(Self {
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
        })
    }
    fn invalidate(&mut self, cache: &mut Cache) -> Result<()> {
        let mut ranges = self
            .mem
            .dirty
            .lock()
            .map_err(|_| anyhow::anyhow!("PVG dirty list unavailable"))?;
        for (pa, len) in ranges.drain(..) {
            if len == 4 && pa.wrapping_sub(self.fifo.base) < u64::from(self.fifo.start.min(16384)) {
                self.fifo.stamp_writes += 1;
            }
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
        {
            let mut h = self
                .mem
                .handoff
                .lock()
                .map_err(|_| anyhow::anyhow!("PVG mapper unavailable"))?;
            h.regs = Some([regs[19], regs[21], regs[22]]);
            h.tables = Some((mmu.ttbr, mmu.tcr, mmu.sctlr));
            h.published += 1;
        }
        let status = self.access(false, 0x1018, buf, false, cache);
        let mut h = self
            .mem
            .handoff
            .lock()
            .map_err(|_| anyhow::anyhow!("PVG mapper unavailable"))?;
        h.regs = None;
        h.tables = None;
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
        }
        if load {
            buf.copy_from_slice(&val.to_le_bytes()[..buf.len()]);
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
        if tick {
            self.next = now + Duration::from_micros(16667);
            ensure!(
                unsafe { reims_vgpu_qemu_device_poll(self.id) } == 0,
                "PVG poll failed"
            );
        }
        ensure!(
            unsafe { reims_vgpu_qemu_device_drain(self.id) } == 0,
            "PVG drain failed"
        );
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
                    if let Some(video) = capture.as_deref_mut() {
                        self.present(video, action);
                    }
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
            if status == 0 && kind == 1 {
                self.present(video, HostAction::scanout_gen(id, w, h, generation));
            }
        }
        self.invalidate(cache)?;
        Ok(irq)
    }
    fn present(&mut self, video: &mut Capture, a: HostAction) {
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
        let mut pixels = vec![0; (w * h * 4) as usize];
        let rc = unsafe {
            reims_vgpu_qemu_scanout_copy(
                self.id,
                a.a0 as u32,
                pixels.as_mut_ptr(),
                (4 * w) as u32,
                w as u32,
                h as u32,
                a.a3 as u32,
            )
        };
        if rc == 0 {
            self.scans += 1;
            video.present(w as usize, h as usize, pixels);
        } else if rc != REIMS_VGPU_QEMU_EMPTY {
            self.failed += 1;
        }
    }
    pub fn report(&self) {
        if let Ok(h) = self.mem.handoff.lock() {
            eprintln!(
                "VMApple | PVG mapper published={} register_reads={} kva_reads={} misses={}",
                h.published, h.register_reads, h.kva_reads, h.misses
            );
        }
        let q = &self.fifo;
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gpa_callbacks_stay_inside_ram() {
        let board = Board::apple(65536);
        let mem = Memory {
            handoff: Mutex::default(),
            board,
            ram: GuestMemory::allocate(board.size),
            start: Instant::now(),
            dirty: Mutex::default(),
            wake: AtomicBool::new(false),
        };
        let ctx = std::ptr::from_ref(&mem).cast_mut().cast();
        let mut output = 0;
        assert_eq!(unsafe { xreg(ctx, 19, &mut output) }, -2);
        mem.handoff.lock().unwrap().regs = Some([1, 2, 3]);
        assert_eq!(unsafe { xreg(ctx, 21, &mut output) }, 0);
        assert_eq!(output, 2);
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
    fn fifo_observes_consumed_commands_only() {
        let board = Board::apple(65536);
        let mem = Memory {
            handoff: Mutex::default(),
            board,
            ram: GuestMemory::allocate(board.size),
            start: Instant::now(),
            dirty: Mutex::default(),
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
