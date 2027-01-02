//! Single-core ARMv8-A board. The guest physical map is independent of
//! host pointers. OpenVMM owns the RAM, PL011, GIC and device lifecycle.
mod apple;
pub use apple::{check_network, check_pvg};
mod atomic;
mod barrier;
mod board;
mod bti;
mod cache;
mod clock;
mod console;
mod ctrr;
mod image;
mod memory;
mod mmu;
mod pauth;
mod profile;
mod reference;
mod registers;
mod scalar;
mod simd;
mod userspace;

use crate::Report;
use crate::jit::Frame;
use anyhow::{Context, Result, bail, ensure};
use barrier::Barrier;
use board::Board;
use cache::{Cache, Stop};
use clock::Clock;
use guestmem::GuestMemory;
use memory_range::MemoryRange;
use mmu::{Access, Fault, Mmu};
use pal_async::DefaultPool;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, atomic::Ordering};
use std::time::{Duration, Instant};
use userspace::UserspaceTrace;
use virt::io::CpuIo;
use virt_support_gic::{Distributor, Redistributor};

pub use apple::{cold_boot, dfu, firmware, verify_llb, xnu};
pub use console::Console;

const BASE: u64 = 0x4000_0000;
const SIZE: usize = 512 << 20;
// Cache translations in 4 KiB slices even when the guest uses 16 KiB pages.
const PAGE: u64 = 4096;
const GICD: u64 = 0x0800_0000;
const GICD_SIZE: u64 = 0x10000;
const GICR: u64 = 0x080a_0000;
const GICR_SIZE: u64 = 0x20000;
const HZ: u64 = 24_000_000;
const UART_POLL_TICKS: u64 = HZ / 100;
const DISK_IDLE_POLL_TICKS: u64 = HZ / 1000;
const PACED_STEP_TICKS: u64 = HZ / 500;
const MIN_SLEEP_TICKS: u64 = HZ / 10000;
const EL_MASK: u64 = 3 << 2;
const BTYPE: u64 = 3 << 10;
const SSBS: u64 = 1 << 12;
const PAN: u64 = 1 << 22;
const UAO: u64 = 1 << 23;
const DIT: u64 = 1 << 24;
const SCTLR_DSSBS: u64 = 1 << 44;
const FIQ: u64 = 1 << 6;
const IRQ: u64 = 1 << 7;
const QUANTUM: u64 = 4096;
const WFI: u32 = 0xd503207f;

fn is_vector(word: u32) -> bool {
    word >> 24 == 0xce || word & 0x8e000000 == 0x0e000000 || word & 0xfe000000 == 0x9e000000
}

fn uses_fp(word: u32) -> bool {
    is_vector(word) || word & 0x0e000000 == 0x0c000000 || word & 0xffdfffc0 == 0xd51b4400
}

enum Target {
    Check,
    Linux,
    Apple(Box<apple::Devices>),
    Xnu(Box<apple::Devices>),
}

impl Target {
    fn apple(&mut self) -> Result<&mut apple::Devices> {
        match self {
            Self::Apple(dev) | Self::Xnu(dev) => Ok(dev),
            _ => bail!("VMApple devices unavailable"),
        }
    }
}

struct Boot {
    target: Target,
    pc: u64,
    arg: u64,
    verbose: bool,
}

fn boot(ram: GuestMemory, boot: Boot) -> Result<Report> {
    let mut pool = DefaultPool::new();
    let guest = crate::Guest::System(Box::new(Vp::new(boot)?));
    pool.run_until(crate::machine(pool.driver(), ram, guest))
}

pub fn linux(kernel: &Path, initrd: Option<&Path>, verbose: bool) -> Result<()> {
    let ram = GuestMemory::allocate(SIZE);
    let (pc, arg) = image::load(&ram, kernel, initrd)?;
    boot(
        ram,
        Boot {
            target: Target::Linux,
            pc,
            arg,
            verbose,
        },
    )?;
    println!("PSCI SYSTEM_OFF");
    Ok(())
}

pub fn check(verbose: bool) -> Result<()> {
    for granule in [4, 16] {
        let ram = GuestMemory::allocate(SIZE);
        ram.write_at(0, image::CHECK)?;
        let report = boot(
            ram,
            Boot {
                target: Target::Check,
                pc: BASE,
                arg: granule,
                verbose,
            },
        )?;
        ensure!(
            report.serial == "PASS\n",
            "guest check failed: {:?}",
            report.serial
        );
        println!(
            "{granule} KiB | MMU, fault recovery, EL0/SVC, timer IRQ, code invalidation | passed"
        );
    }
    apple::check(verbose)?;
    println!("VMApple | configuration, GIC, timer, PAN, PAC, LSE, boot DMA, PL011 | passed");
    println!("ARM64 system verified | PSCI SYSTEM_OFF");
    Ok(())
}

#[derive(Default)]
struct Timer {
    ctl: u64,
    compare: u64,
    pending: bool,
}

#[derive(Default, Clone, Copy)]
struct AssistCounts {
    memory: u64,
    atomics: u64,
    simd: u64,
    auth: u64,
    system: u64,
    scalar: u64,
}

struct Gic {
    dist: Arc<Distributor>,
    cpu: Redistributor,
    enable: bool,
    group0: bool,
    priority: u64,
}

pub struct Vp {
    start: Instant,
    boot: Boot,
    frame: Frame,
    mmu: Mmu,
    cache: Cache,
    pac: pauth::Memo,
    gic: Gic,
    timers: [Timer; 2],
    pstate: u64,
    other_sp: u64,
    regs: BTreeMap<u32, u64>,
    vbar: u64,
    elr: u64,
    spsr: u64,
    esr: u64,
    far: u64,
    instructions: u64,
    idle_ticks: u64,
    clock: Clock,
    display_divisor: u64,
    entries: u64,
    assists: u64,
    breakdown: AssistCounts,
    userspace_trace: Option<Box<UserspaceTrace>>,
    history: [u64; 16],
    faults: u64,
    irqs: u64,
    svc: u64,
    mmio: u64,
    last_mmio: u64,
    invalidations: u64,
}

impl Vp {
    #[cfg(test)]
    fn for_test(pc: u64, arg: u64) -> Self {
        Self::new(Boot {
            target: Target::Check,
            pc,
            arg,
            verbose: false,
        })
        .unwrap()
    }

    fn new(boot: Boot) -> Result<Self> {
        let board = match &boot.target {
            Target::Apple(dev) | Target::Xnu(dev) => dev.board,
            _ => Board::default(),
        };
        let mut dist = Distributor::new(
            board.gicd,
            MemoryRange::new(board.gicr..board.gicr + GICR_SIZE),
            if board.apple { 288 } else { 64 },
        )?;
        let cpu = dist.add_redistributor(0, true);
        let mut frame = Frame {
            pc: boot.pc,
            ..Default::default()
        };
        frame.x[0] = boot.arg;

        let xnu_disk_boot = matches!(&boot.target, Target::Xnu(dev) if dev.disk_boot);
        let trace_userspace = boot.verbose && xnu_disk_boot;
        let wall_clock = matches!(&boot.target, Target::Xnu(_))
            && std::env::var("MAGO_ARM64_WALL_CLOCK").as_deref() == Ok("true");
        if matches!(&boot.target, Target::Xnu(_)) {
            eprintln!("VMApple | clock host_monotonic={wall_clock}");
        }
        let install = matches!(&boot.target, Target::Xnu(dev) if dev.install && !dev.disk_boot);
        let clock = Clock::new(install, wall_clock);
        // Keep ordinary boots, restores, virtual time and pre-scanout timing
        // unchanged. The parent watchdog and host I/O stay on real time.
        let display_divisor = if xnu_disk_boot
            && wall_clock
            && std::env::var("MAGO_ARM64_PROBE_ISC").as_deref() == Ok("1")
        {
            match std::env::var("MAGO_PVG_CLOCK_DIVISOR").as_deref() {
                Ok("2") => 2,
                Ok("4") => 4,
                Ok("8") => 8,
                Ok("1") | Err(_) => 1,
                _ => bail!("MAGO_PVG_CLOCK_DIVISOR must be 1, 2, 4 or 8"),
            }
        } else {
            1
        };
        if clock == Clock::AwaitMux {
            eprintln!("VMApple | restore clock virtual until USB mux session");
        }

        Ok(Self {
            frame,
            boot,
            start: Instant::now(),
            mmu: Mmu {
                board,
                ..Default::default()
            },
            cache: Cache::default(),
            pac: Default::default(),
            gic: Gic {
                dist: Arc::new(dist),
                cpu,
                enable: false,
                group0: false,
                priority: 0,
            },
            timers: Default::default(),
            pstate: 0x3c5,
            other_sp: 0,
            regs: Default::default(),
            vbar: 0,
            elr: 0,
            spsr: 0,
            esr: 0,
            far: 0,
            instructions: 0,
            idle_ticks: 0,
            clock,
            display_divisor,
            entries: 0,
            assists: 0,
            breakdown: AssistCounts::default(),
            userspace_trace: trace_userspace.then(Box::default),
            history: [0; 16],
            faults: 0,
            irqs: 0,
            svc: 0,
            mmio: 0,
            last_mmio: 0,
            invalidations: 0,
        })
    }

    pub fn uart(&self) -> u64 {
        self.mmu.board.uart
    }

    pub fn report(&self, bytes: Vec<u8>) -> Result<Report> {
        if self.boot.verbose {
            eprintln!(
                "{} instructions, {} blocks compiled, {} dispatches, {} faults, {} IRQs, {} SVCs, {} MMIO accesses in {:.3}s",
                self.instructions,
                self.cache.compiled,
                self.entries,
                self.faults,
                self.irqs,
                self.svc,
                self.mmio,
                self.start.elapsed().as_secs_f64()
            );
            eprintln!(
                "JIT {:.3}s | {} assists, {} code pages invalidated, {} blocks evicted",
                self.cache.translation.as_secs_f64(),
                self.assists,
                self.invalidations,
                self.cache.evicted
            );
            let counts = &self.breakdown;
            eprintln!(
                "Assists | memory {}, atomics {}, SIMD {}, PAC {}, system {}, scalar {}",
                counts.memory,
                counts.atomics,
                counts.simd,
                counts.auth,
                counts.system,
                counts.scalar
            );
        }

        let serial = String::from_utf8(bytes)
            .unwrap_or_else(|err| String::from_utf8_lossy(err.as_bytes()).into_owned());
        if let Target::Apple(dev) = &self.boot.target {
            if self.boot.verbose && !dev.test {
                for line in serial.lines() {
                    eprintln!("PL011 | {}", line.escape_default());
                }
            }
            ensure!(
                dev.probed() && (!dev.verify_llb || self.frame.pc == apple::LLB_ENTRY),
                "firmware exited before completing the storage probe"
            );
        }
        if let Target::Xnu(dev) = &self.boot.target {
            dev.finish_storage()?;
            if dev.disk_boot {
                let storage = if dev.trial {
                    "trial writes discarded, original images unchanged"
                } else {
                    "both disks flushed"
                };
                if dev.host_stop {
                    eprintln!(
                        "VMApple | host stopped VP during shutdown, guest poweroff unconfirmed, {storage}"
                    );
                } else {
                    eprintln!("VMApple | guest powered off, {storage}");
                }

                if !dev.shutdown_requested() {
                    ensure!(
                        dev.config_read && apple::installed_userspace(&serial),
                        "cold boot exited without evidence of macOS 27 userspace on disk"
                    );
                }
            } else {
                if serial.contains("Skipping local policy generation.") {
                    let ucrt_failed = serial.contains("Retrieving production UCRT failed");
                    let dcrt_failed = serial.contains("Retrieving production DCRT failed");
                    let recovery_write = serial.contains("writing system recoveryOS local policy");
                    eprintln!(
                        "VMApple | restore skipped default LocalPolicy generation. UCRT_failed={ucrt_failed} DCRT_failed={dcrt_failed} recovery_policy_write={recovery_write}. Inspect Preboot before retrying."
                    );
                }
                ensure!(
                    dev.config_read && apple::booted(&serial),
                    "restore boot ended without the expected restored_external readiness sequence"
                );
            }

            let userspace_ready = dev.user_calls >= 2
                && self.mmu.sctlr & 1 != 0
                && self.mmu.tcr >> 30 & 3 == 1
                && self.mmu.tcr >> 14 & 3 == 2;
            ensure!(
                dev.shutdown_requested() || userspace_ready,
                "missing EL0 syscall activity or unexpected XNU translation state"
            );
            if self.boot.verbose {
                eprintln!("VMApple | {} Darwin SVCs from EL0", dev.user_calls);
            }
        }
        if matches!(self.boot.target, Target::Check) {
            ensure!(
                self.mmu.sctlr & 1 != 0
                    && self.faults == 1
                    && self.irqs > 0
                    && self.svc == 1
                    && self.invalidations > 0,
                "incomplete system check"
            );
        }

        Ok(Report {
            serial,
            result: 0,
            blocks: self.cache.compiled as usize,
            instructions: self.instructions,
            elapsed: self.start.elapsed(),
            translation: self.cache.translation,
            fast_memory: 0,
            slow_memory: self.mmio,
            dispatches: self.entries,
        })
    }

    fn user(&self) -> bool {
        self.pstate & EL_MASK == 0
    }

    fn nzcv(&self) -> u64 {
        self.frame
            .nzcv
            .iter()
            .fold(0, |v, &bit| (v << 1) | bit as u64)
            << 28
    }

    fn state(&mut self, value: u64) {
        let changed = self.pstate ^ value;
        if changed & 1 != 0 {
            std::mem::swap(&mut self.frame.x[31], &mut self.other_sp);
        }

        let switched_el = changed & EL_MASK != 0;
        if switched_el {
            self.cache.switch_el();
        }
        // PAN only affects privileged accesses in the newly active bank.
        if value & EL_MASK != 0 && (switched_el || changed & PAN != 0) {
            self.cache.set_pan(value & PAN != 0);
        }

        self.pstate = value & (0x3cf | PAN | UAO | DIT | SSBS | BTYPE);
        if switched_el {
            self.cache.set_pointer_mode(self.user());
            self.frame.fp_enabled = self.fp_enabled();
        }
        self.mmu.pan = self.pstate & PAN != 0;
        self.frame.nzcv = std::array::from_fn(|i| ((value >> (31 - i)) & 1) as u8);
    }

    fn exception(&mut self, irq: bool, esr: u64, pc: u64) {
        let user_irq = irq && self.user();
        if let Some(trace) = &mut self.userspace_trace {
            if user_irq {
                trace.user_irq(&self.frame);
            }
            trace.schedule.trap(self.instructions, irq);
        }
        let offset = if self.user() {
            0x400
        } else if self.pstate & 1 != 0 {
            0x200
        } else {
            0
        };
        if self.boot.verbose
            && !irq
            && esr >> 26 != 0x15
            && let Target::Xnu(dev) = &mut self.boot.target
            && dev.disk_boot
        {
            dev.record_boot_exception(self.frame.pc, esr, self.far);
        }
        let flags = self.nzcv();
        self.spsr = self.pstate | flags;
        self.elr = pc;
        self.frame.exclusive_size = 0;
        let pan = if self.mmu.board.apple && self.mmu.sctlr & (1 << 23) == 0 {
            PAN
        } else {
            self.pstate & PAN
        };
        // ERET restores the previous SSBS from SPSR.
        let ssbs = if self.mmu.sctlr & SCTLR_DSSBS != 0 {
            SSBS
        } else {
            0
        };
        self.state(0x3c5 | flags | pan | ssbs | (self.pstate & DIT));

        if irq {
            self.irqs += 1;
        } else {
            self.esr = esr;
        }
        self.frame.pc = self.vbar.wrapping_add(offset + if irq { 128 } else { 0 });
    }

    fn abort(&mut self, fault: Fault) -> Result<()> {
        self.faults += 1;
        self.far = fault.va;

        let class = if fault.access == Access::Fetch {
            // A same-EL abort doesn't necessarily switch cache banks.
            self.cache.invalidate_va(fault.va);
            0x20
        } else {
            0x24
        };
        let ec = class + u64::from(!self.user());
        let write = u64::from(fault.access == Access::Write);
        let esr = (ec << 26) | (1 << 25) | (write << 6) | fault.status;
        ensure!(
            self.vbar != 0 && self.frame.pc != self.vbar.wrapping_add(0x200),
            "unhandled abort at {:#x}, ESR={esr:#x}",
            fault.va
        );

        if self.boot.verbose && self.faults <= 8 {
            eprintln!(
                "Guest page fault PC={:#x} FAR={:#x} ESR={esr:#x}",
                self.frame.pc, fault.va
            );
        }
        self.exception(false, esr, self.frame.pc);
        Ok(())
    }

    fn ticks(&self) -> u64 {
        // XNU charges guest processes for time spent compiling code on the
        // host if the generic timer follows wall time. Use 10 instructions
        // per 24 MHz tick for this isolated single-VP boot. The supervisor
        // and the boot watchdog still use the host monotonic clock.
        if self.clock.virtual_time() && matches!(self.boot.target, Target::Xnu(_)) {
            return self.idle_ticks.saturating_add(self.instructions / 10);
        }
        self.clock.ticks(self.host_ticks())
    }

    fn host_ticks(&self) -> u64 {
        (self.start.elapsed().as_nanos() * HZ as u128 / 1_000_000_000) as u64
    }

    fn update_timers(&mut self) {
        let now = self.ticks();

        for (timer, intid) in self.timers.iter_mut().zip([30, 27]) {
            let high = timer.ctl & 3 == 1 && now >= timer.compare;
            if high != timer.pending {
                if high && let Some(trace) = &mut self.userspace_trace {
                    trace.schedule.deadline(intid as u32, now - timer.compare);
                    trace.schedule.timer(intid as u32);
                }
                self.gic.cpu.set_ppi_irq(intid, high);
            }
            timer.pending = high;
        }
    }

    // ISR_EL1 reports the interrupt lines before PSTATE.DAIF masking.
    // Only ICC_IAR reads acknowledge them. This VP has no SError source.
    fn interrupt_status(&mut self) -> u64 {
        self.update_timers();
        if self.gic.priority == 0 {
            return 0;
        }

        let mut status = 0;
        if self.gic.enable && self.gic.dist.irq_pending(&self.gic.cpu, true) {
            status |= IRQ;
        }
        if self.gic.group0 && self.gic.dist.irq_pending(&self.gic.cpu, false) {
            status |= FIQ;
        }
        status
    }

    fn interrupts_unmasked(&self) -> bool {
        self.pstate & IRQ == 0 || self.gic.group0 && self.pstate & FIQ == 0
    }

    fn take_interrupt(&mut self) -> bool {
        if !self.interrupts_unmasked() {
            return false;
        }

        let pending = self.interrupt_status() & !self.pstate;
        if pending == 0 {
            return false;
        }

        self.exception(true, 0, self.frame.pc);
        if pending & FIQ != 0 {
            self.frame.pc = self.frame.pc.wrapping_add(128);
        }
        true
    }

    fn wait(&mut self, ram: &GuestMemory, poll: &mut impl FnMut()) -> Result<()> {
        while self.interrupt_status() == 0 {
            ensure!(
                match self.boot.target {
                    Target::Apple(_) => self.start.elapsed() < apple::PROBE_TIMEOUT,
                    _ => true,
                },
                "VMApple stalled waiting for interrupt"
            );
            // The NAT worker uses wall time. Deliver queued frames before
            // skipping to a virtual retransmission timer, even on an idle VP.
            let (disk_boot, pace_tcp) = if let Target::Xnu(dev) = &mut self.boot.target
                && dev.disk_boot
            {
                let transition = dev.service_boot(ram, &mut self.cache, &self.gic.dist)?;
                if dev.has_scanout() {
                    self.clock.display(&self.start, self.display_divisor);
                    if let Some(trace) = &mut self.userspace_trace {
                        trace.schedule.scanout(self.instructions);
                    }
                }
                if transition || dev.host_stop {
                    self.frame.exclusive_size = 0;
                    break;
                }
                (true, dev.pace_tcp())
            } else {
                (false, false)
            };

            // While the host is relaying a restore request, avoid
            // fast-forwarding guest timers past the upstream response.
            let proxy_pending = matches!(&self.boot.target,Target::Xnu(dev) if !dev.disk_boot && dev.proxy_pending());
            let now = self.ticks();
            let next_interrupt = self
                .timers
                .iter()
                .filter(|timer| timer.ctl & 3 == 1)
                .map(|timer| timer.compare.saturating_sub(now))
                .min()
                .or(self.live().then_some(UART_POLL_TICKS));
            let (delta, pace) = match next_interrupt {
                Some(delta) => (delta, pace_tcp || proxy_pending),
                // A disk guest can still wake on RX or a shutdown request.
                None if disk_boot || proxy_pending => (DISK_IDLE_POLL_TICKS, true),
                None => bail!("WFI with no interrupt source"),
            };
            if delta == 0 {
                break;
            }

            if self.clock.virtual_time() && matches!(self.boot.target, Target::Xnu(_)) {
                let delta = if pace {
                    let step = delta.min(PACED_STEP_TICKS);
                    if step >= MIN_SLEEP_TICKS {
                        std::thread::sleep(Duration::from_nanos(step * 1_000_000_000 / HZ));
                    }
                    step
                } else {
                    delta
                };
                self.idle_ticks = self
                    .idle_ticks
                    .checked_add(delta)
                    .context("VMApple timer overflow")?;
                poll();
                break;
            }
            let step = delta.min(if pace {
                PACED_STEP_TICKS
            } else {
                UART_POLL_TICKS
            });
            if !self.clock.virtual_time() && step < MIN_SLEEP_TICKS {
                std::thread::yield_now();
            } else {
                std::thread::sleep(Duration::from_nanos(step * 1_000_000_000 / HZ));
            }
            poll();
        }
        Ok(())
    }

    pub fn run(
        &mut self,
        ram: &GuestMemory,
        io: &impl CpuIo,
        mut poll: impl FnMut(),
    ) -> Result<()> {
        let result = self.execute(ram, io, &mut poll);
        let guest_ticks = self.ticks();
        if let Some(trace) = &mut self.userspace_trace {
            if let Target::Xnu(dev) = &self.boot.target {
                trace.schedule.display(dev.display_totals(), guest_ticks);
            }
            trace.schedule.report(self.instructions, true);
            trace.finish(&self.frame, self.pstate);
        }

        if let Target::Apple(dev) = &self.boot.target {
            dev.summary();
        }
        if let Target::Xnu(dev) = &mut self.boot.target
            && dev.disk_boot
        {
            dev.finish_diagnostics(ram);
            if self.boot.verbose {
                eprintln!(
                    "VMApple | cold boot stopped at PC={:#x} after {} instructions, {}",
                    self.frame.pc,
                    self.instructions,
                    dev.boot_summary()
                );
            }
            // On a normal power-off report() flushes both disks. A guest
            // reset or fault must also persist firmware writes such as NVRAM.
            if let Err(cause) = &result {
                if let Err(flush) = dev.finish_storage() {
                    bail!("cold boot failed ({cause:#}), flushing disks also failed: {flush:#}");
                }
                if dev.trial {
                    eprintln!("VMApple | trial checkpoint in RAM, original images unchanged");
                } else {
                    eprintln!("VMApple | both disks flushed on reset or fault");
                }
            }
        }
        if let Target::Xnu(dev) = &mut self.boot.target
            && !dev.disk_boot
        {
            dev.sample_restore(ram, true);
        }
        result.with_context(|| {
            let location = format!(
                "PC={:#018x} EL{} ESR={:#x} FAR={:#x} after {} instructions",
                self.frame.pc,
                self.pstate >> 2 & 3,
                self.esr,
                self.far,
                self.instructions
            );
            if !self.boot.verbose {
                return location;
            }

            let mut recent = self.history;
            recent.rotate_left(self.entries as usize % self.history.len());
            format!(
                "{location}\nregisters {:x?}\nrecent dispatch PCs {:x?}\nCause",
                self.frame.x, recent
            )
        })
    }

    fn execute(
        &mut self,
        ram: &GuestMemory,
        io: &impl CpuIo,
        poll: &mut impl FnMut(),
    ) -> Result<()> {
        let mut progress = Instant::now();
        let mut profile = (self.boot.verbose && matches!(self.boot.target, Target::Xnu(_)))
            .then(profile::Profile::new);
        let mut irq_poll = 0;
        let disk_boot = matches!(&self.boot.target, Target::Xnu(dev) if dev.disk_boot);
        let mut reference = matches!(&self.boot.target, Target::Xnu(dev) if dev.reference_boot);

        if reference {
            eprintln!("VMApple | single-step firmware reference mode until RAM dispatch");
        }

        let mut trace_first_ram_dispatch = disk_boot && (self.boot.verbose || reference);

        loop {
            if let Target::Apple(dev) = &self.boot.target {
                // 26C91 queries USB on both the successful and failure paths.
                // For a staged LLB, require the actual ROM handoff instead.
                if dev.verify_llb && dev.board.ram(self.frame.pc, 4).is_some() {
                    ensure!(
                        self.frame.pc == apple::LLB_ENTRY && dev.probed(),
                        "unexpected VMApple firmware handoff at {:#x}",
                        self.frame.pc
                    );
                    return Ok(());
                }

                if dev.complete() {
                    if self.boot.verbose {
                        let granule = match self.mmu.tcr >> 14 & 3 {
                            0 => "4 KiB",
                            2 => "16 KiB",
                            _ => "other",
                        };
                        eprintln!(
                            "VMApple | stopped at PC={:#x} EL{}, MMU={}, TG0={granule}",
                            self.frame.pc,
                            self.pstate >> 2 & 3,
                            self.mmu.sctlr & 1 != 0
                        );
                    }
                    return Ok(());
                }
                ensure!(
                    self.instructions < 500_000_000 && self.start.elapsed() < apple::PROBE_TIMEOUT,
                    "firmware probe timed out before completing the storage probe"
                );
            }
            // The supervisor bounds both XNU probes and cold boots. Installs
            // have an inactivity watchdog covering execution and WFI alike.
            if let Target::Xnu(dev) = &mut self.boot.target {
                if !dev.disk_boot && self.entries.is_multiple_of(16384) {
                    dev.sample_restore(ram, false);
                }
                if dev.disk_boot {
                    if !dev.xnu_userspace {
                        if self.frame.pc >> 48 == 0xffff {
                            dev.observe_kernel_entry(ram, &self.mmu, &self.frame.x);
                        }
                        dev.observe_video(ram, self.frame.x[0], None);
                    }

                    if self.entries.is_multiple_of(1024) {
                        if dev.xnu_userspace && self.entries.is_multiple_of(65536) {
                            dev.observe_video(ram, 0, Some(&self.mmu));
                        }
                        let transition = dev.service_boot(ram, &mut self.cache, &self.gic.dist)?;
                        if dev.has_scanout() {
                            self.clock.display(&self.start, self.display_divisor);
                            if let Some(trace) = &mut self.userspace_trace {
                                trace.schedule.scanout(self.instructions);
                            }
                        }
                        if transition {
                            self.frame.exclusive_size = 0;
                            irq_poll = 0;
                        }
                        if dev.host_stop {
                            return Ok(());
                        }
                    }

                    // This marks execution in RAM without identifying the image.
                    if trace_first_ram_dispatch && dev.board.ram(self.frame.pc, 4).is_some() {
                        trace_first_ram_dispatch = false;
                        reference = false;
                        let prior = self.entries.wrapping_sub(1) as usize % self.history.len();
                        eprintln!(
                            "VMApple | first dispatch in RAM range PC={:#x} previous={:#x} after {} instructions, {}",
                            self.frame.pc,
                            self.history[prior],
                            self.instructions,
                            dev.boot_summary()
                        );
                    }
                } else if self.entries.is_multiple_of(256)
                    && dev.restore_waiting.load(Ordering::Relaxed)
                {
                    // Posting the first USB read can complete guest descriptors
                    // outside an MMIO instruction. Recheck interrupts after DMA.
                    if dev.service_restore(ram, &mut self.cache, &self.gic.dist)? {
                        return Ok(());
                    }
                    if self.clock == Clock::AwaitMux && dev.mux_active() {
                        let guest = self.ticks();
                        let host = self.host_ticks();
                        self.clock = Clock::Slew { host, guest };
                        eprintln!(
                            "VMApple | restore clock mux_active=true guest_minus_host_ms={} max_slew_ppm=125000",
                            (i128::from(guest) - i128::from(host)) / i128::from(HZ / 1000)
                        );
                    }
                    self.frame.exclusive_size = 0;
                    irq_poll = 0;
                }
            }
            let index = self.entries as usize % self.history.len();
            self.history[index] = self.frame.pc;
            self.entries += 1;

            // This VP drives the PL011 synchronously, including while Linux
            // runs code that does not access the UART.
            if self.live() && self.entries.is_multiple_of(1024) {
                poll();
            }
            if self.boot.verbose
                && self.entries.is_multiple_of(4096)
                && progress.elapsed().as_secs() >= 5
            {
                if matches!(self.boot.target, Target::Xnu(_)) {
                    let guest = self.ticks() / (HZ / 1000);
                    let host = self.start.elapsed().as_millis() as i128;
                    eprintln!(
                        "VMApple | clock guest_ms={guest} host_ms={host} guest_minus_host_ms={}",
                        i128::from(guest) - host
                    );
                }
                if self.svc == 0 || self.mmu.board.apple {
                    eprintln!(
                        "PC={:#x}, {} instructions, {} blocks compiled",
                        self.frame.pc, self.instructions, self.cache.compiled
                    );
                }

                let guest_ticks = self.ticks();
                if let Some(trace) = &mut self.userspace_trace {
                    trace.schedule.report(self.instructions, false);
                    trace.progress(&self.frame);
                    if let Target::Xnu(dev) = &self.boot.target {
                        trace.schedule.display(dev.display_totals(), guest_ticks);
                        dev.net_report();
                    }
                }

                progress = Instant::now();
            }

            ensure!(
                !matches!(self.boot.target, Target::Check) || self.entries < 500_000,
                "guest self-test stalled"
            );
            // Linked blocks already run for up to QUANTUM instructions.
            // Avoid taking the GIC locks on every assisted instruction in
            // XNU. Recheck on interrupt-mask changes, WFI and device I/O.
            if self.instructions >= irq_poll && self.interrupts_unmasked() {
                if self.take_interrupt() {
                    continue;
                }
                if matches!(self.boot.target, Target::Xnu(_)) {
                    irq_poll = self.instructions + 256;
                }
            }

            if self.mmu.board.apple && self.pstate & BTYPE != 0 && !self.landing(ram)? {
                continue;
            }

            let entry = self.frame.pc;
            let user = self.user();
            let start = profile.as_mut().and_then(|profile| profile.begin(self));
            let stop = if reference {
                self.reference_step(ram)?
            } else {
                self.cache
                    .run(&mut self.frame, &self.mmu, ram, user, QUANTUM)?
            };
            let assist_timing = profile
                .as_mut()
                .and_then(|profile| profile.observe(entry, self, &stop, start));
            if let Stop::Fault(fault) = stop {
                self.abort(fault)?;
                continue;
            }

            self.instructions += QUANTUM - self.frame.remaining;
            if let Stop::Assist(word) = stop {
                self.assists += 1;
                let old_mask = self.pstate & (IRQ | FIQ);
                let prev_mmio = self.mmio;
                let powered_off = self
                    .assist(word, ram, io, poll)
                    .with_context(|| format!("instruction {word:#010x}"))?;
                if let (Some(timing), Some(profile)) = (assist_timing, &mut profile) {
                    profile.finish_assist(timing, self);
                }
                let mask_changed = self.pstate & (IRQ | FIQ) != old_mask;
                if word == WFI || mask_changed || self.mmio != prev_mmio {
                    irq_poll = 0;
                }
                if powered_off {
                    return Ok(());
                }
            }
        }
    }

    fn read(&self, reg: u32) -> u64 {
        if reg == 31 {
            0
        } else {
            self.frame.x[reg as usize]
        }
    }

    fn write(&mut self, reg: u32, value: u64) {
        if reg != 31 {
            self.frame.x[reg as usize] = value;
        }
    }

    fn next(&mut self) {
        self.frame.pc = self.frame.pc.wrapping_add(4);
    }

    fn assist(
        &mut self,
        w: u32,
        ram: &GuestMemory,
        io: &impl CpuIo,
        poll: &mut impl FnMut(),
    ) -> Result<bool> {
        let fp = uses_fp(w);

        if self.boot.verbose {
            let counts = &mut self.breakdown;
            if fp {
                counts.simd += 1;
            } else if pauth::matches(w) {
                counts.auth += 1;
            } else if atomic::is_atomic(w) {
                counts.atomics += 1;
            } else if w & 0x0a000000 == 0x08000000 {
                counts.memory += 1;
            } else if w & 0xfe000000 == 0xd4000000 || w & 0xfe000000 == 0xd6000000 {
                counts.system += 1;
            } else {
                counts.scalar += 1;
            }
        }

        if fp && !self.fp_enabled() {
            // Linux uses FPEN to lazily switch vector state between tasks.
            self.exception(false, 0x1e000000, self.frame.pc);
            return Ok(false);
        }

        match w {
            _ if w & 0xffdffc1f == 0xd61f0000 => {
                if !self.branch_type(w, ram)? {
                    return Ok(false);
                }
                let target = self.read(w >> 5 & 31);
                if w & (1 << 21) != 0 {
                    self.write(30, self.frame.pc.wrapping_add(4));
                }
                self.frame.pc = target;
                return Ok(false);
            }
            _ if pauth::matches(w) => {
                if w & 0xfedff800 == 0xd61f0800 && !self.branch_type(w, ram)? {
                    return Ok(false);
                }
                if self.pauth(w)? {
                    return Ok(false);
                }
            }
            _ if is_vector(w) => self.simd(w)?,
            0xd4000002 if !self.user() => match self.frame.x[0] as u32 {
                0x84000008 => {
                    if matches!(&self.boot.target, Target::Xnu(dev) if dev.disk_boot) {
                        eprintln!("VMApple | guest PSCI SYSTEM_OFF at PC={:#x}", self.frame.pc);
                    }
                    return Ok(true);
                }
                call @ (0xc1000000..=0xc1000006 | 0xc10000f0) if self.mmu.board.apple => {
                    self.apple_hvc(call)?;
                }
                0x84000009 => {
                    if let Target::Xnu(dev) = &mut self.boot.target
                        && dev.disk_boot
                    {
                        eprintln!(
                            "VMApple | guest PSCI SYSTEM_RESET at PC={:#x} shutdown_requested={}",
                            self.frame.pc,
                            dev.shutdown_requested()
                        );
                        if dev.shutdown_requested() {
                            dev.host_stop = true;
                            eprintln!("VMApple | suppressing restart during shutdown");
                            return Ok(true);
                        }
                        return Err(dev.reset_request(self.frame.pc));
                    }
                    bail!("guest requested a reset")
                }
                0x84000000 => self.frame.x[0] = 0x10000,
                0x8400000a => {
                    self.frame.x[0] = match self.frame.x[1] as u32 {
                        0x84000000 | 0x84000008..=0x8400000a => 0,
                        _ => u64::MAX,
                    }
                }
                _ => self.frame.x[0] = u64::MAX,
            },
            0xd69f03e0 if !self.user() => {
                ensure!(matches!(self.spsr & 31, 0 | 4 | 5), "invalid ERET mode");
                let from_kernel = self.frame.pc >> 48 == 0xffff;
                self.state(self.spsr);
                self.frame.pc = self.elr;

                if from_kernel && self.user() && self.frame.pc >> 48 == 0 {
                    // iBoot's microkernel also makes EL0 calls. Only XNU
                    // returns from the upper address range into userspace.
                    if let Target::Xnu(dev) = &mut self.boot.target
                        && dev.disk_boot
                        && !dev.xnu_userspace
                    {
                        dev.xnu_userspace = true;
                        dev.observe_video(ram, 0, Some(&self.mmu));
                        eprintln!(
                            "VMApple | XNU first EL0 return PC={:#x} instructions={}",
                            self.frame.pc, self.instructions
                        );
                    }
                    if let Some(trace) = &mut self.userspace_trace {
                        trace.enter(ram, &self.mmu, &self.frame, self.instructions);
                    }
                }

                return Ok(false);
            }
            _ if w & 0xffe0001f == 0xd4000001 => {
                // Darwin uses SVC #0x80. Count actual user traps, then deliver
                // them through XNU's exception vectors like any other SVC.
                if w == 0xd4001001
                    && self.user()
                    && self.frame.pc >> 48 == 0
                    && let Target::Xnu(dev) = &mut self.boot.target
                    && (!dev.disk_boot || dev.xnu_userspace)
                {
                    dev.user_calls += 1;
                    if let Some(trace) = &mut self.userspace_trace {
                        trace.record_svc(&self.frame, ram, &self.mmu);
                    }
                }
                if let Target::Xnu(dev) = &mut self.boot.target {
                    dev.firmware_svc(self.frame.pc, (w >> 5) as u16);
                }

                self.svc += 1;
                self.exception(
                    false,
                    0x5600_0000 | u64::from(w >> 5 & 65535),
                    self.frame.pc.wrapping_add(4),
                );
                return Ok(false);
            }
            0xe7ffdefe | 0xe7ffdeff if self.mmu.board.apple && !self.user() => {
                // XNU's TRAP_DEBUGGER deliberately uses an undefined word.
                if self.boot.verbose {
                    eprintln!(
                        "VMApple | XNU debugger trap at PC={:#x}, delivering synchronous exception",
                        self.frame.pc
                    );
                }
                self.exception(false, 0x0200_0000, self.frame.pc);
                return Ok(false);
            }
            _ if w & 0xffe0001f == 0xd4200000 && self.user() => {
                // EL0 BRK is a synchronous exception at the faulting PC.
                self.exception(
                    false,
                    0xf2000000 | u64::from(w >> 5 & 0xffff),
                    self.frame.pc,
                );
                return Ok(false);
            }
            WFI => {
                self.wait(ram, poll)?;
                if matches!(&self.boot.target, Target::Xnu(dev) if dev.host_stop) {
                    return Ok(true);
                }
            }
            _ if w & 0xfffff0ff == 0xd503305f => self.frame.exclusive_size = 0,
            _ if let Some(barrier) = Barrier::decode(w) => {
                let user = self.user();
                barrier.execute(&mut self.frame, user);
            }
            _ if w & 0xfffff01f == 0xd503201f => {} // architectural hints
            _ if w & 0xfff80000 == 0xd5080000 => return self.sys(w, ram).map(|()| false),
            _ if w & 0xffc00000 == 0xd5000000 => self.register(w)?,
            _ if w & 0x0a000000 == 0x08000000 => {
                if !self.memory(w, ram, io, poll)? {
                    return Ok(false);
                }
            }
            _ => self.scalar(w)?,
        }
        self.next();
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xnu_wall_clock_ignores_virtual_idle_and_instruction_cost() {
        let mut vp = Vp::for_test(0, 0);
        vp.boot.target = Target::Xnu(Box::new(apple::Devices::new(1 << 20, 7, false)));
        vp.idle_ticks = HZ * 3600;
        vp.instructions = 10 * HZ;
        assert_eq!(vp.ticks(), HZ * 3601);
        vp.clock = Clock::Host;
        vp.start = Instant::now() - Duration::from_secs(2);
        assert!((HZ * 2..HZ * 10).contains(&vp.ticks()));
    }
    #[test]
    fn boot_both_granules() {
        check(false).unwrap();
    }

    #[test]
    fn unsupported_instruction_reports_location() {
        let ram = GuestMemory::allocate(SIZE);
        ram.write_plain(0, &u32::MAX).unwrap();
        let err = boot(
            ram,
            Boot {
                target: Target::Check,
                pc: BASE,
                arg: 4,
                verbose: false,
            },
        )
        .err()
        .unwrap();
        let text = format!("{err:#}");
        assert!(
            text.contains("PC=0x0000000040000000 EL1") && text.contains("instruction 0xffffffff"),
            "{text}"
        );
    }

    #[test]
    fn dispatches_dit_and_sb_from_el0() {
        let ram = GuestMemory::allocate(SIZE);
        let code = [
            0xd5184020u32, // MSR ELR_EL1, X0
            0xd518401f,    // MSR SPSR_EL1, XZR
            0xd69f03e0,    // ERET
            0xd503415f,    // MSR DIT, #1
            0xd50330ff,    // SB
            0xd53b42a1,    // MRS X1, DIT
            0xd503405f,    // MSR DIT, #0
            0xd53b42a2,    // MRS X2, DIT
            u32::MAX,      // intentional stop
        ];
        for (index, word) in code.iter().enumerate() {
            ram.write_plain(index as u64 * 4, word).unwrap();
        }

        let err = boot(
            ram,
            Boot {
                target: Target::Check,
                pc: BASE,
                arg: BASE + 12,
                verbose: true,
            },
        )
        .err()
        .unwrap();
        let text = format!("{err:#}");

        assert!(text.contains("PC=0x0000000040000020 EL0"), "{text}");
        assert!(text.contains("registers [4000000c, 1000000, 0,"), "{text}");
    }

    #[test]
    fn exception_round_trip_preserves_user_state() {
        let mut vp = Vp::for_test(BASE, 4);
        vp.vbar = BASE + 2048;
        vp.frame.x[31] = 0x1000;
        vp.other_sp = 0x2000;
        vp.state(0xa0000000);
        assert_eq!(vp.frame.x[31], 0x2000);
        vp.exception(false, 0x56000001, 0x44);
        assert_eq!(
            (vp.frame.x[31], vp.frame.pc, vp.spsr, vp.elr),
            (0x1000, BASE + 0xc00, 0xa0000000, 0x44)
        );
        vp.state(vp.spsr);
        assert!(vp.user());
        assert_eq!((vp.frame.x[31], vp.nzcv()), (0x2000, 0xa0000000));
        assert!(vp.register(0xd5181000).is_err()); // MSR SCTLR_EL1,x0
    }
}
