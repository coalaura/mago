// Build the same position-independent guest for both host targets. No ARM SDK,
// C runtime or linker needed. objcopy can read this object as generic ELF.
use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=probe.S");

    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let object = output.join("probe.o");

    assert!(
        Command::new("clang")
            .args(["--target=aarch64-none-elf", "-c", "probe.S", "-o"])
            .arg(&object)
            .status()
            .expect("assemble ARM64 probe")
            .success()
    );

    assert!(
        Command::new("objcopy")
            .args(["-I", "elf64-little", "-O", "binary", "-j", ".text"])
            .arg(object)
            .arg(output.join("probe.bin"))
            .status()
            .expect("extract ARM64 probe")
            .success()
    );
}
