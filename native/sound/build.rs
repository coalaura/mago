use std::env;
use std::process::Command;

fn main() {
    let mut build = cc::Build::new();
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        build.file("wasapi.c");
        println!("cargo:rustc-link-lib=ole32");
    } else {
        // Use the system headers for the SPA pod builders. Load PipeWire only
        // when needed so servers without a desktop can still run the binary.
        let flags = Command::new("pkg-config")
            .args(["--cflags", "libpipewire-0.3"])
            .output()
            .expect("pkg-config is required for PipeWire headers");
        assert!(flags.status.success(), "install libpipewire-0.3-dev");
        for flag in String::from_utf8(flags.stdout).unwrap().split_whitespace() {
            build.flag(flag);
        }
        build.file("pipewire.c");
        println!("cargo:rustc-link-lib=dl");
    }
    build.compile("mago_audio");
    for file in ["wasapi.c", "pipewire.c", "audio.h"] {
        println!("cargo:rerun-if-changed={file}");
    }
}
