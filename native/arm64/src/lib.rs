//! An in-memory test machine for the embedded OpenVMM engine. The architecture
//! of virt::Processor's saved state is fixed at build time, so use OpenVMM's
//! architecture-independent CPU/device interface for this single software VP.

mod cpu;
mod jit;

use anyhow::{Result, ensure};
use chipset_device::poll_device::PollDevice;
use futures::io::Cursor;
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

const PROBE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/probe.bin"));
const DATA: u64 = 0x4000;
const UART: u64 = 0x0900_0000;
const SEED: u64 = 0x0123_4567_89ab_cdef;

pub struct Report {
    pub serial: String,
    pub result: u64,
    pub blocks: usize,
    pub instructions: u64,
    pub elapsed: Duration,
}

/// Return the guest report and the time spent in the native reference loop.
pub fn probe(iterations: u32) -> Result<(Report, Duration)> {
    ensure!(
        (1..=100_000_000).contains(&iterations),
        "iterations must be 1-100000000"
    );

    let iterations = u64::from(iterations);
    let budget = 6 * iterations + 1024;
    let mut pool = DefaultPool::new();
    let report = pool.run_until(boot(pool.driver(), PROBE, iterations, budget))?;

    // Check independently of the translator and outside the measured interval.
    let start = Instant::now();
    let mut expected = SEED;
    for counter in (1..=iterations).rev() {
        expected = expected.wrapping_add(counter);
        expected ^= expected << 13;
        expected ^= expected >> 7;
        expected ^= expected << 17;
    }
    let reference_elapsed = start.elapsed();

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

    Ok((report, reference_elapsed))
}

async fn boot(driver: DefaultDriver, image: &[u8], iterations: u64, budget: u64) -> Result<Report> {
    ensure!(image.len() <= DATA as usize, "image overlaps guest data");

    let ram = GuestMemory::allocate(2 * DATA as usize);
    ram.write_at(0, image)?;
    ram.write_plain(DATA, &iterations)?;
    ram.write_plain(DATA + 8, &SEED)?;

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

    let (serial, output) = detachable(Connected::new(Cursor::new(Vec::new())));
    let uart = builder.arc_mutex_device("pl011").try_add(|_| {
        SerialPl011::new(
            "console".into(),
            UART,
            LineInterrupt::detached(),
            Box::new(serial),
            None,
        )
    })?;

    let (chipset, _devices) = builder.build()?;
    let cpu_io = AdaptedChipset::new(chipset, FatalErrorPolicy::Panic(Arc::new(|| {})));
    let mut processor = cpu::Processor::new(&ram, &cpu_io);

    units.start().await;

    let start = Instant::now();
    let reason = processor.run(image.len() as u64, budget).await;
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
    uart.lock()
        .poll_device(&mut Context::from_waker(Waker::noop()));
    units.stop().await;
    shutdown?;

    let serial = String::from_utf8(output.detach().into_inner().into_inner())?;
    Ok(Report {
        serial,
        result: ram.read_plain(DATA + 16)?,
        blocks: processor.blocks,
        instructions: processor.instructions,
        elapsed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translated_guest_matches_reference() {
        // Independent AArch64 results, including both sides of the JIT quantum.
        for (iterations, expected) in [
            (1, 0x3f2800d19923e66b),
            (2, 0x80680adef4686f67),
            (4095, 0xcbb128866c5a1254),
            (4096, 0x17328e7e7414f103),
            (4097, 0x61cfb74f0b14291d),
            (1_000_000, 0x163fbc7d9114a9cc),
            (100_000_000, 0x22d8bbe40587c27c),
        ] {
            let (report, _) = probe(iterations).unwrap();

            assert_eq!(report.result, expected);
            assert_eq!(report.instructions, 6 * u64::from(iterations) + 86);
            assert_eq!(report.blocks, 12);
        }
    }

    #[test]
    fn rejects_invalid_iterations() {
        assert!(probe(0).is_err());
        assert!(probe(100_000_001).is_err());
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
