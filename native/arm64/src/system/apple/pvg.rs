//! Optional VMApple MMIO display. The pre-PCI Reims device speaks the
//! built-in AppleParavirtGPU protocol. Only the VP drives its ABI. Memory
//! callbacks copy through GuestMemory and never export host pointers to RAM.
use super::{Board, Cache, Distributor, PAGE, capture::Capture};
use anyhow::{Result, ensure};
use guestmem::GuestMemory;
use pvg::qemu::{abi::*, host_ops::ReimsVgpuHostOps};
use pvg::runtime::host::{HostAction, HostActionKind};
use std::ffi::c_void;
use std::sync::{
    Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

const GFX_IRQ: u32 = 32 + 0x11;
const IOSFC_IRQ: u32 = 32 + 0x10;

struct Memory {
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
unsafe extern "C" fn clock(ctx: *mut c_void) -> u64 {
    unsafe { context(ctx) }.start.elapsed().as_nanos() as u64
}
unsafe extern "C" fn wake(ctx: *mut c_void) {
    unsafe { context(ctx) }.wake.store(true, Ordering::Release);
}
unsafe extern "C" fn is_ram(ctx: *mut c_void, pa: u64) -> i32 {
    i32::from(unsafe { context(ctx) }.board.ram(pa, 1).is_some())
}

pub(super) struct Display {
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
    fn invalidate(&self, cache: &mut Cache) -> Result<()> {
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
            board,
            ram: GuestMemory::allocate(board.size),
            start: Instant::now(),
            dirty: Mutex::default(),
            wake: AtomicBool::new(false),
        };
        let ctx = std::ptr::from_ref(&mem).cast_mut().cast();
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
