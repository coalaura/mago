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
    let Some(iterations) = iterations.filter(|_| args.next().is_none()) else {
        eprintln!("Expected an ARM64 probe iteration count");
        process::exit(1);
    };

    let (report, reference) = match mago_arm64::probe(iterations) {
        Ok(result) => result,
        Err(err) => {
            eprintln!("ARM64 probe failed: {err:#}");
            process::exit(1);
        }
    };

    println!("PL011 | {}", report.serial.trim_end());
    println!(
        "{} guest instructions, {} blocks, {:.3} ms including translation",
        report.instructions,
        report.blocks,
        report.elapsed.as_secs_f64() * 1000.0
    );
    println!(
        "Native reference loop  {:.3} ms",
        reference.as_secs_f64() * 1000.0
    );
    println!("Verified result {:016x} | PSCI SYSTEM_OFF", report.result);
    process::exit(0);
}
