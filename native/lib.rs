// The Go supervisor re-execs itself for every boot. OpenVMM terminates
// that process on power-off or reset, leaving the supervisor in control.
extern crate openvmm_hypervisors as _;
extern crate openvmm_resources as _;

use std::ffi::{OsStr, OsString};
use std::process;

crypto::ensure_single_backend!();

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn mago_openvmm() {
    // The probe needs the engine process but no OpenVMM CLI configuration.
    let mut args = std::env::args_os().skip(2);
    if args.next().as_deref() == Some(OsStr::new("--ovm-arm64-probe")) {
        run_arm64_probe(args);
    }

    openvmm_entry::openvmm_main()
}

fn run_arm64_probe(mut args: impl Iterator<Item = OsString>) -> ! {
    let iterations = args.next().and_then(|value| value.to_str()?.parse().ok());
    let mut args = args.peekable();
    let verbose = args.next_if(|arg| arg == "--verbose").is_some();

    let Some(iterations) = iterations.filter(|_| args.next().is_none()) else {
        eprintln!("Expected an ARM64 probe iteration count");
        process::exit(1);
    };

    let suite = match mago_arm64::probe(iterations) {
        Ok(result) => result,
        Err(err) => {
            eprintln!("ARM64 probe failed: {err:#}");
            process::exit(1);
        }
    };

    print_arm64_probe(&suite, verbose);
    process::exit(0);
}

fn print_arm64_probe(suite: &[mago_arm64::Measurement], verbose: bool) {
    let baseline = &suite[0].report;

    println!("PL011 | {}", baseline.serial.trim_end());
    println!(
        "{:<9} {:>7} {:>9} {:>9} {:>11} {:>9} {:>16}",
        "Workload", "JIT ms", "Run ms", "Native ms", "Guest insns", "RAM ops", "Result"
    );
    for row in suite {
        let report = &row.report;
        println!(
            "{:<9} {:>7.3} {:>9.3} {:>9.3} {:>11} {:>9} {:016x}",
            row.name,
            report.translation.as_secs_f64() * 1000.0,
            report.elapsed.as_secs_f64() * 1000.0,
            row.reference.as_secs_f64() * 1000.0,
            report.instructions,
            report.fast_memory,
            report.result
        );
    }

    if verbose {
        for row in suite {
            eprintln!(
                "{:<9}  {} translated blocks, {} JIT entries",
                row.name, row.report.blocks, row.report.dispatches
            );
        }
    }

    println!(
        "Verified {} workloads | {} MMIO accesses each | PSCI SYSTEM_OFF",
        suite.len(),
        baseline.slow_memory
    );
}
