//! Single-core ARMv8-A board. The guest physical map is independent of
//! host pointers. OpenVMM owns the RAM, PL011, GIC and device lifecycle.
mod cache;
mod console;
mod image;
mod memory;
mod mmu;
mod registers;
mod scalar;
mod simd;

use crate::Report;
use crate::jit::Frame;
use anyhow::{Context, Result, bail, ensure};
use cache::{Cache, Stop};
use guestmem::GuestMemory;
use memory_range::MemoryRange;
use mmu::{Access, Fault, Mmu};
use pal_async::DefaultPool;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use virt::io::CpuIo;
use virt_support_gic::{Distributor, Redistributor};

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
const IRQ: u64 = 1 << 7;
const QUANTUM: u64 = 4096;

fn is_ram(pa: u64, len: usize) -> bool {
    pa >= BASE && len <= SIZE && pa - BASE <= (SIZE - len) as u64
}

struct Boot {
    linux: bool,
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
            linux: true,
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
                linux: false,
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
    println!("ARM64 system verified | PSCI SYSTEM_OFF");
    Ok(())
}

#[derive(Default)]
struct Timer {
    ctl: u64,
    compare: u64,
    pending: bool,
}

struct Gic {
    dist: Arc<Distributor>,
    cpu: Redistributor,
    enable: bool,
    priority: u64,
}

pub struct Vp {
    start: Instant,
    boot: Boot,
    frame: Frame,
    vectors: [u128; 32],
    mmu: Mmu,
    cache: Cache,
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
    exclusive: Option<(u64, usize)>,
    instructions: u64,
    entries: u64,
    assists: u64,
    history: [u64; 16],
    faults: u64,
    irqs: u64,
    svc: u64,
    mmio: u64,
    invalidations: u64,
}

impl Vp {
    fn new(boot: Boot) -> Result<Self> {
        let mut dist = Distributor::new(GICD, MemoryRange::new(GICR..GICR + GICR_SIZE), 64)?;
        let cpu = dist.add_redistributor(0, true);
        let mut frame = Frame {
            pc: boot.pc,
            ..Default::default()
        };
        frame.x[0] = boot.arg;

        Ok(Self {
            frame,
            vectors: [0; 32],
            boot,
            start: Instant::now(),
            mmu: Mmu::default(),
            cache: Cache::default(),
            gic: Gic {
                dist: Arc::new(dist),
                cpu,
                enable: false,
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
            exclusive: None,
            instructions: 0,
            entries: 0,
            assists: 0,
            history: [0; 16],
            faults: 0,
            irqs: 0,
            svc: 0,
            mmio: 0,
            invalidations: 0,
        })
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
        }

        if !self.boot.linux {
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
            serial: String::from_utf8(bytes)?,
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
        self.pstate & 12 == 0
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

        if changed & 12 != 0 {
            self.cache.flush();
        }

        self.pstate = value & 0x3cf;
        self.frame.nzcv = std::array::from_fn(|i| ((value >> (31 - i)) & 1) as u8);
    }

    fn exception(&mut self, irq: bool, esr: u64, pc: u64) {
        let offset = if self.user() {
            0x400
        } else if self.pstate & 1 != 0 {
            0x200
        } else {
            0
        };
        let flags = self.nzcv();
        self.spsr = self.pstate | flags;
        self.elr = pc;
        self.exclusive = None;
        self.state(0x3c5 | flags);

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

        let class = if fault.access == Access::Fetch { 0x20 } else { 0x24 };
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
        (self.start.elapsed().as_nanos() * HZ as u128 / 1_000_000_000) as u64
    }

    fn pending(&mut self) -> bool {
        let now = self.ticks();

        for (timer, intid) in self.timers.iter_mut().zip([30, 27]) {
            let high = timer.ctl & 3 == 1 && now >= timer.compare;
            if high != timer.pending {
                self.gic.cpu.set_ppi_irq(intid, high);
            }
            timer.pending = high;
        }

        self.gic.enable && self.gic.priority != 0 && self.gic.dist.irq_pending(&self.gic.cpu, true)
    }

    fn wait(&mut self, poll: &mut impl FnMut()) -> Result<()> {
        while !self.pending() {
            let now = self.ticks();
            let delta = self
                .timers
                .iter()
                .filter(|timer| timer.ctl & 3 == 1)
                .map(|timer| timer.compare.saturating_sub(now))
                .min()
                .or(self.boot.linux.then_some(UART_POLL_TICKS))
                .context("WFI with no interrupt source")?;
            if delta == 0 {
                break;
            }

            let nanos = delta.min(UART_POLL_TICKS) * 1_000_000_000 / HZ;
            std::thread::sleep(Duration::from_nanos(nanos));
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
                "{location}\nregisters {:x?}\nrecent dispatch PCs {:x?}",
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

        loop {
            let index = self.entries as usize % self.history.len();
            self.history[index] = self.frame.pc;
            self.entries += 1;

            // Keep PL011 input moving even when Linux doesn't access the UART.
            if self.boot.linux && self.entries.is_multiple_of(1024) {
                poll();
            }

            if self.boot.verbose && self.entries.is_multiple_of(4096) && progress.elapsed().as_secs() >= 5 {
                if self.svc == 0 {
                    eprintln!(
                        "PC={:#x}, {} instructions, {} blocks compiled",
                        self.frame.pc, self.instructions, self.cache.compiled
                    );
                }
                progress = Instant::now();
            }

            ensure!(
                self.boot.linux || self.entries < 500_000,
                "guest self-test stalled"
            );
            if self.pstate & IRQ == 0 && self.pending() {
                self.exception(true, 0, self.frame.pc);
                continue;
            }

            let user = self.user();
            let stop = self.cache.run(&mut self.frame, &self.mmu, ram, user, QUANTUM)?;
            if let Stop::Fault(fault) = stop {
                self.abort(fault)?;
                continue;
            }

            self.instructions += QUANTUM - self.frame.remaining;
            if let Stop::Assist(word) = stop {
                self.assists += 1;
                let powered_off = self
                    .assist(word, ram, io, poll)
                    .with_context(|| format!("instruction {word:#010x}"))?;
                if powered_off {
                    return Ok(());
                }
            }
        }
    }

    fn read(&self, reg: u32) -> u64 {
        if reg == 31 { 0 } else { self.frame.x[reg as usize] }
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
        let vector = w & 0x8e000000 == 0x0e000000 || w & 0xfe000000 == 0x9e000000;
        let vector_memory = w & 0x0e000000 == 0x0c000000;
        let fp_status = w & 0xffdfffc0 == 0xd51b4400;
        if (vector || vector_memory || fp_status) && !self.fp_enabled() {
            // Linux uses FPEN to lazily switch vector state between tasks.
            self.exception(false, 0x1e000000, self.frame.pc);
            return Ok(false);
        }

        match w {
            _ if vector => self.simd(w)?,
            0xd4000002 if !self.user() => match self.frame.x[0] as u32 {
                0x84000008 => return Ok(true),
                0x84000009 => bail!("guest requested a reset"),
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
                self.state(self.spsr);
                self.frame.pc = self.elr;
                return Ok(false);
            }
            _ if w & 0xffe0001f == 0xd4000001 => {
                self.svc += 1;
                self.exception(
                    false,
                    0x5600_0000 | u64::from(w >> 5 & 65535),
                    self.frame.pc.wrapping_add(4),
                );
                return Ok(false);
            }
            0xd503207f => self.wait(poll)?,
            _ if w & 0xfffff0ff == 0xd503305f => self.exclusive = None,
            _ if matches!(w & 0xfffff0ff, 0xd503309f | 0xd50330bf) || w == 0xd5033fdf => {
                std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
            }
            _ if w & 0xfffff01f == 0xd503201f => {} // architectural hints
            _ if w & 0xfff80000 == 0xd5080000 => self.sys(w, ram)?,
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
                linux: false,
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
    fn exception_round_trip_preserves_user_state() {
        let mut vp = Vp::new(Boot {
            linux: false,
            pc: BASE,
            arg: 4,
            verbose: false,
        })
        .unwrap();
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
