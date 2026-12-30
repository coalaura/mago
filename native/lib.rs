// The Go supervisor re-execs itself for every boot. OpenVMM terminates
// that process on power-off or reset, leaving the supervisor in control.
#[cfg(not(mago_arm64_only))]
extern crate openvmm_hypervisors as _;
#[cfg(not(mago_arm64_only))]
extern crate openvmm_resources as _;

use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process;

#[cfg(not(mago_arm64_only))]
crypto::ensure_single_backend!();

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
pub extern "C" fn mago_openvmm() {
    // The software VP uses OpenVMM devices directly.
    let mut args = std::env::args_os().skip(2);
    if args.next().as_deref() == Some(OsStr::new("--ovm-arm64")) {
        run_arm64(args);
    }

    #[cfg(not(mago_arm64_only))]
    openvmm_entry::openvmm_main();
    #[cfg(mago_arm64_only)]
    {
        eprintln!("This build supports only ARM64 guests");
        process::exit(2)
    }
}

fn run_arm64(args: impl Iterator<Item = OsString>) -> ! {
    let mut args = args.peekable();
    let verbose = args.next_if(|arg| arg == "--verbose").is_some();
    let watch = args.next_if(|arg| arg == "--watch").is_some();
    let mode = args.next();
    let mode = mode.as_deref().and_then(OsStr::to_str);
    let first = args.next();
    let second = args.next();

    let result = match (mode, first, second, args.next()) {
        (Some("bench"), Some(count), None, None) => count
            .to_str()
            .and_then(|value| value.parse().ok())
            .map(|iterations| {
                mago_arm64::probe(iterations).map(|suite| print_arm64_probe(&suite, verbose))
            }),
        (Some("network-check"), None, None, None) => Some(mago_arm64::check_network()),
        (Some("vulkan"), None, None, None) => {
            Some(mago_arm64::vulkan::probe().and_then(|(kind, version)| {
                eprintln!("VMApple | Vulkan probe readback=true device_type={kind} api={version}");
                mago_arm64::check_pvg()
            }))
        }
        (Some("check"), None, None, None) => Some(mago_arm64::check(verbose)),
        (Some("restore" | "install"), Some(dir), Some(state), None) => Some(mago_arm64::xnu(
            Path::new(&dir),
            Path::new(&state),
            mode == Some("install"),
            verbose,
            watch,
        )),
        (Some("cold-boot" | "trial-boot"), Some(path), Some(dir), None) => {
            let trial = mode == Some("trial-boot");
            Some(mago_arm64::cold_boot(
                Path::new(&path),
                Path::new(&dir),
                verbose,
                trial,
            ))
        }
        (Some("verify-llb"), Some(path), Some(dir), None) => Some(mago_arm64::verify_llb(
            Path::new(&path),
            Path::new(&dir),
            verbose,
        )),
        (Some("dfu"), Some(path), Some(dir), None) => {
            Some(mago_arm64::dfu(Path::new(&path), Path::new(&dir), verbose))
        }
        (Some("firmware"), Some(path), Some(dir), None) => Some(mago_arm64::firmware(
            Path::new(&path),
            Path::new(&dir),
            verbose,
        )),
        (Some("linux"), Some(image), initrd, None) => {
            let initrd = initrd.as_deref().map(Path::new);
            Some(mago_arm64::linux(Path::new(&image), initrd, verbose))
        }
        _ => None,
    };

    match result {
        Some(Ok(())) => process::exit(0),
        Some(Err(err)) => eprintln!("ARM64: {err:#}"),
        None => eprintln!("Invalid ARM64 engine arguments"),
    }

    process::exit(1)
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
