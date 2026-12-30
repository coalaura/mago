//! A single-core ARM64 machine for the embedded OpenVMM engine. The architecture
//! of virt::Processor's saved state is fixed at build time, so use OpenVMM's
//! architecture-independent CPU/device interface for this single software VP.

mod bench;
mod cpu;
mod decode;
mod emit;
mod jit;
mod system;
#[cfg(test)]
mod tests;
pub mod vulkan;

use anyhow::{Context as _, Result, ensure};
use chipset_device::poll_device::PollDevice;
use futures::io::AllowStdIo;
use guestmem::GuestMemory;
use pal_async::{DefaultDriver, DefaultPool};
use serial_core::serial_io::{Connected, detachable};
use serial_pl011::SerialPl011;
use state_unit::StateUnits;
use std::sync::Arc;
use std::task::{Context, Waker};
use std::time::{Duration, Instant};
use virt::VpHaltReason;
use vm_resource::ResourceResolver;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::vm_task::{SingleDriverBackend, VmTaskDriverSource};
use vmcore::vmtime::{VmTime, VmTimeKeeper};
use vmm_core::partition_unit::Halt;
use vmm_core::vmotherboard_adapter::{AdaptedChipset, FatalErrorPolicy};
use vmm_core::vmtime_unit::run_vmtime;
use vmotherboard::options::{BaseChipsetDevices, BaseChipsetFoundation};
use vmotherboard::{BaseChipsetBuilder, PowerEvent, PowerEventHandler};

pub use system::{check, check_network, check_pvg, cold_boot, dfu, firmware, linux, verify_llb, xnu};

const RODATA: u64 = 0x3000;
const DATA: u64 = 0x4000;
const RAM_SIZE: usize = 0x8000;
const UART: u64 = 0x0900_0000;
const SEED: u64 = 0x0123_4567_89ab_cdef;
const GREETING: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/greeting.bin"));

enum Guest<'a> {
    Benchmark { image: &'a [u8], budget: u64 },
    System(Box<system::Vp>),
}

pub struct Measurement {
    pub name: &'static str,
    pub report: Report,
    pub reference: Duration,
}

pub struct Report {
    pub serial: String,
    pub result: u64,
    pub blocks: usize,
    pub instructions: u64,
    pub elapsed: Duration,
    pub translation: Duration,
    pub fast_memory: u64,
    pub slow_memory: u64,
    pub dispatches: u64,
}

pub fn probe(iterations: u32) -> Result<Vec<Measurement>> {
    ensure!(
        (1..=100_000_000).contains(&iterations),
        "iterations must be 1-100000000"
    );

    let mut pool = DefaultPool::new();
    let mut suite = Vec::with_capacity(bench::WORKLOADS.len());

    for workload in &bench::WORKLOADS {
        let measurement = measure(&mut pool, workload, u64::from(iterations));
        suite.push(measurement.with_context(|| workload.name)?);
    }

    Ok(suite)
}

fn measure(
    pool: &mut DefaultPool,
    workload: &bench::Workload,
    iterations: u64,
) -> Result<Measurement> {
    let budget = 64 * iterations + 1024;
    let report = pool.run_until(boot(pool.driver(), workload.image, iterations, budget))?;

    let start = Instant::now();
    let expected = (workload.reference)(std::hint::black_box(iterations));
    let reference = start.elapsed();

    ensure!(
        report.result == expected,
        "guest result {:#018x}, expected {expected:#018x}",
        report.result
    );
    ensure!(
        report.serial == "Hello from ARM64!\n",
        "unexpected PL011 output: {:?}",
        report.serial
    );
    // The terminating NUL isn't sent, but the PL011 ID read adds one exit.
    ensure!(
        report.slow_memory == GREETING.len() as u64,
        "unexpected memory exits: {}",
        report.slow_memory
    );

    Ok(Measurement {
        name: workload.name,
        report,
        reference,
    })
}

async fn boot(driver: DefaultDriver, image: &[u8], iterations: u64, budget: u64) -> Result<Report> {
    ensure!(
        image.len() <= RODATA as usize && RODATA + GREETING.len() as u64 <= DATA,
        "image overlaps guest data"
    );

    let ram = GuestMemory::allocate(RAM_SIZE);
    ram.write_at(0, image)?;
    ram.write_at(RODATA, GREETING)?;
    ram.write_plain(DATA, &iterations)?;
    ram.write_plain(DATA + 8, &SEED)?;

    machine(driver, ram, Guest::Benchmark { image, budget }).await
}

async fn machine(driver: DefaultDriver, ram: GuestMemory, guest: Guest<'_>) -> Result<Report> {
    let source = VmTaskDriverSource::new(SingleDriverBackend::new(driver.clone()));
    let mut units = StateUnits::new();
    let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
    let time = keeper.builder().build(&driver).await?;
    let clock = units.add("vmtime").spawn(driver, async move |recv| {
        run_vmtime(&mut keeper, recv).await;
    })?;

    let (halt, _events) = Halt::new();
    let halt = Arc::new(halt);
    let foundation = BaseChipsetFoundation {
        is_restoring: false,
        untrusted_dma_memory: ram.clone(),
        trusted_vtl0_dma_memory: ram.clone(),
        power_event_handler: halt.clone(),
        debug_event_handler: halt.clone(),
        vmtime: &time,
        vmtime_unit: clock.handle(),
        doorbell_registration: None,
    };
    let builder = BaseChipsetBuilder::new(foundation, BaseChipsetDevices::empty())
        .build(&source, &units, &ResourceResolver::new())
        .await?
        .chipset_builder;

    let (console, irq, base) = match &guest {
        Guest::System(vp) => (vp.console()?, vp.serial_irq(), vp.uart()),
        Guest::Benchmark { .. } => (
            system::Console::capture(None),
            LineInterrupt::detached(),
            UART,
        ),
    };
    let (serial, output) = detachable(Connected::new(AllowStdIo::new(console)));
    let uart = builder.arc_mutex_device("pl011").try_add(|_| {
        SerialPl011::new("console".into(), base, irq, Box::new(serial), None)
            .map(SerialPl011::with_rts_flow_control)
    })?;

    let (chipset, _devices) = builder.build()?;
    let cpu_io = AdaptedChipset::new(chipset, FatalErrorPolicy::Panic(Arc::new(|| {})));
    let poll_uart = || {
        uart.lock()
            .poll_device(&mut Context::from_waker(Waker::noop()))
    };

    let (image, budget) = match guest {
        Guest::Benchmark { image, budget } => (image, budget),
        Guest::System(mut vp) => {
            units.start().await;
            let outcome = vp.run(&ram, &cpu_io, poll_uart);
            poll_uart();
            units.stop().await;
            outcome?;

            halt.on_power_event(PowerEvent::PowerOff);
            return vp.report(output.detach().into_inner().into_inner().bytes);
        }
    };
    let mut processor = cpu::Processor::new(&ram, &cpu_io);

    let start = Instant::now();
    let program = jit::Program::translate(image)?;
    let translation = start.elapsed();

    units.start().await;

    let start = Instant::now();
    let reason = processor.run(&program, budget).await;
    let elapsed = start.elapsed();

    let shutdown = reason.and_then(|reason| {
        ensure!(
            matches!(reason, VpHaltReason::PowerOff),
            "missing PSCI shutdown"
        );
        halt.on_power_event(PowerEvent::PowerOff);
        Ok(())
    });

    // Drain queued bytes synchronously before detaching the in-memory sink.
    poll_uart();
    units.stop().await;
    shutdown?;

    let serial = String::from_utf8(output.detach().into_inner().into_inner().bytes)?;
    Ok(Report {
        serial,
        result: ram.read_plain(DATA + 16)?,
        blocks: program.blocks,
        instructions: processor.instructions,
        elapsed,
        translation,
        fast_memory: processor.frame.fast_memory,
        slow_memory: processor.slow_memory,
        dispatches: processor.dispatches,
    })
}

#[cfg(test)]
mod probe_tests {
    use super::*;

    #[test]
    fn translated_guest_matches_reference() {
        // Preserve the original RC1 checksums and dynamic instruction counts.
        for (iterations, expected) in [
            (1u32, 0x3f2800d19923e66b),
            (2, 0x80680adef4686f67),
            (4095, 0xcbb128866c5a1254),
            (4096, 0x17328e7e7414f103),
            (4097, 0x61cfb74f0b14291d),
            (1_000_000, 0x163fbc7d9114a9cc),
            (100_000_000, 0x22d8bbe40587c27c),
        ] {
            let report = measure(
                &mut DefaultPool::new(),
                &bench::WORKLOADS[0],
                u64::from(iterations),
            )
            .unwrap()
            .report;

            assert_eq!(report.result, expected);
            assert_eq!(report.instructions, 6 * u64::from(iterations) + 86);
            assert_eq!(report.blocks, 13);
            assert_eq!(report.fast_memory, 22);
        }
    }

    #[test]
    fn rejects_invalid_iterations() {
        assert!(probe(0).is_err());
        assert!(probe(100_000_001).is_err());
    }

    #[test]
    fn compiled_guests_match_reference() {
        for iterations in [1, 2, 31, 1024, 4096, 32769, 100_000] {
            let suite = probe(iterations).unwrap();
            let count = u64::from(iterations);
            assert_eq!(suite.len(), 6);

            for item in &suite[1..3] {
                assert_eq!(item.report.result, suite[0].report.result);
                assert_eq!(item.report.instructions, 8 * count + 86);
            }

            assert_eq!(suite[2].report.fast_memory, 22 + 2 * count);

            for item in suite {
                let report = item.report;
                // Returning to Rust per edge or RAM access would defeat chaining.
                let quanta = report.instructions / (jit::QUANTUM - 64);
                assert!(report.dispatches <= quanta + report.slow_memory + 1);
            }
        }
    }

    fn fault(words: &[u32], expected: &str) {
        let image: Vec<_> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        let mut pool = DefaultPool::new();
        let result = pool.run_until(boot(pool.driver(), &image, 1, 100));

        let Err(err) = result else {
            panic!("unexpected guest success")
        };

        assert!(format!("{err:#}").contains(expected), "{err:#}");
    }

    #[test]
    fn invalid_guest_exits() {
        fault(&[0xffffffff], "unsupported A64");
        fault(&[0xd4000002], "unexpected PSCI");
        fault(&[0x14000000], "instruction budget"); // b .
        fault(&[0x17ffffff], "invalid instruction fetch"); // b .-4
        fault(&[0xf9000002], "immutable guest code"); // str x2, [x0]
        fault(&[0xd2a00020, 0xf9400001], "memory instruction"); // ldr x1, [0x10000]
    }
}
