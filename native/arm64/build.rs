// Build freestanding AArch64 guests with Clang and the pinned Rust toolchain's
// linker. No guest SDK, emulator or cross sysroot is required at runtime.
use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

const GUESTS: [(&str, &str); 6] = [
    ("probe", "BASELINE"),
    ("split", "SPLIT"),
    ("memory", "MEMORY"),
    ("branches", "KERNEL=branches"),
    ("calls", "KERNEL=calls"),
    ("mixed", "KERNEL=mixed"),
];

fn run(command: &mut Command) {
    let status = command
        .status()
        .unwrap_or_else(|err| panic!("{command:?}: {err}"));
    assert!(status.success(), "{command:?}");
}

fn clang() -> Command {
    let mut command = Command::new("clang");
    command.args(["--target=aarch64-none-elf", "-c"]);
    command
}

fn extract(out: &Path, section: &str, name: &str) {
    run(Command::new("objcopy")
        .current_dir(out)
        .args([
            "-I",
            "elf64-little",
            "-O",
            "binary",
            "-j",
            section,
            "guest.elf",
        ])
        .arg(format!("{name}.bin")));
}

fn main() {
    println!("cargo:rerun-if-changed=probe.S");
    println!("cargo:rerun-if-changed=bench.c");

    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let root = Command::new(env::var_os("RUSTC").unwrap())
        .args(["--print", "sysroot"])
        .output()
        .unwrap();
    let linker = PathBuf::from(String::from_utf8(root.stdout).unwrap().trim())
        .join("lib/rustlib")
        .join(env::var("HOST").unwrap())
        .join("bin/rust-lld");

    run(clang()
        .args([
            "-O2",
            "-ffreestanding",
            "-fno-stack-protector",
            "-ffunction-sections",
            "-mgeneral-regs-only",
            "-fno-unroll-loops",
            "bench.c",
            "-o",
        ])
        .arg(out.join("bench.o")));

    for (name, define) in GUESTS {
        run(clang()
            .arg(format!("-D{define}"))
            .args(["probe.S", "-o"])
            .arg(out.join("start.o")));
        run(Command::new(&linker).current_dir(&out).args([
            "-flavor",
            "gnu",
            "-m",
            "aarch64elf",
            "--gc-sections",
            "--image-base=0",
            "-Ttext=0",
            "--section-start=.rodata=0x3000",
            "start.o",
            "bench.o",
            "-o",
            "guest.elf",
        ]));
        extract(&out, ".text", name);
    }

    // All benchmarks link the same greeting at 0x3000.
    extract(&out, ".rodata", "greeting");

    for (name, addr) in [("check", "0x40000000"), ("apple", "0x100000")] {
        println!("cargo:rerun-if-changed={name}.S");
        run(clang()
            .arg(format!("{name}.S"))
            .arg("-o")
            .arg(out.join("start.o")));
        run(Command::new(&linker).current_dir(&out).args([
            "-flavor",
            "gnu",
            "-m",
            "aarch64elf",
            "--image-base=0",
            &format!("-Ttext={addr}"),
            "start.o",
            "-o",
            "guest.elf",
        ]));
        extract(&out, ".text", name);
    }
}
