"""Build the pinned static OpenVMM engine on a Linux build host."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
REVISION = "ea38b80128a452a59406815d2c9ae8f880e263b8"
DIGEST = "4ec3136a65184444be8f24efda780ec9fcde142dd7106e636dfde6a6a874f8ca"
BUILD = ROOT / ".build"
SOURCE = BUILD / ("openvmm-" + REVISION)
RELEASE_TAG = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?")


def command(*args, cwd=ROOT, **kwargs):
    try:
        return subprocess.run(args, cwd=cwd, check=True, **kwargs)
    except subprocess.CalledProcessError as error:
        if error.stdout:
            for line in error.stdout.splitlines():
                event = json.loads(line)
                if event["reason"] == "compiler-message":
                    print(event["message"]["rendered"], file=sys.stderr)
        raise


def unpack(repo, revision, digest, destination):
    archive = BUILD / (revision + ".tar.gz")
    if not archive.exists():
        url = f"https://codeload.github.com/{repo}/tar.gz/{revision}"
        partial = archive.with_suffix(".part")
        with urllib.request.urlopen(url, timeout=120) as response, partial.open("wb") as target:
            shutil.copyfileobj(response, target)
        partial.replace(archive)

    with archive.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError(f"{repo} checksum mismatch in {archive}")

    if destination.exists():
        shutil.rmtree(destination)

    with tarfile.open(archive) as source:
        source.extractall(BUILD, filter="data")

    root = BUILD / f"{repo.split('/')[-1]}-{revision}"
    if root != destination:
        root.rename(destination)


def graphics_bundle():
    # Keep the guest set in lockstep with the wire protocol in the host build.
    source = BUILD / "reims/guest/prebuilt"
    manifest = tomllib.loads((source / "set.toml").read_text())
    expected = ["Graft.kext", "ReimsGraphics.kext", "RgfxGate.kext"]
    if manifest["format"] != 1 or [kext["BundlePath"] for kext in manifest["kext"]] != expected:
        raise ValueError("unexpected Reims guest driver set")

    with zipfile.ZipFile(ROOT / "assets/gpu.zip", "w") as archive:
        for kext in manifest["kext"]:
            name = kext["BundlePath"]
            for field in ("ExecutablePath", "PlistPath"):
                path = name + "/" + kext[field]
                data = (source / path).read_bytes()
                if field == "ExecutablePath" and hashlib.sha256(data).hexdigest() != kext["sha256"]:
                    raise ValueError(f"guest executable checksum mismatch: {path}")

                archive.writestr(zipfile.ZipInfo(path), data, zipfile.ZIP_DEFLATED, compresslevel=9)


def prepare():
    BUILD.mkdir(exist_ok=True)
    unpack("microsoft/openvmm", REVISION, DIGEST, SOURCE)
    unpack("steelbrain/reims-vgpu", "926083754f2818010fbcc32137a28ef0db3d1072",
           "6bce93b2ce5ebddb30097469561439d64d4a255c46fc58d36f8e7210cc8e83d9", BUILD / "reims")
    unpack("steelbrain/metal2vulkan", "00bf49fab9e257ef1e224e43148b765b06b8e281",
           "11bcaee9886ff1e776dded42789164d58750a33bc0fc58312734bb908653bb07", BUILD / "metal")
    graphics_bundle()
    # Last pre-PCI Reims tree with its AppleParavirtGPU MMIO backend.
    # This is independent of the x86 guest kext and PCI protocol.
    unpack("steelbrain/reims-vgpu", "69a57dd69a6958e946c03b73e02db331f330f435",
           "df4c648d775b8e7548f462098e434364780ecaeda6bec37b771493097b696afc", BUILD / "pvg")
    unpack("steelbrain/metal2vulkan", "9e0e99a41dc3cb8bb7e288b531f1698a79fd4b1c",
           "58df45373dd978d4e8450028b15e7ec1366a3c37b58a62cf97d9c085683bf8d2", BUILD / "pvg-metal")
    for package in ("reims-vgpu", "reims-vgpu-vulkan"):
        manifest = BUILD / "pvg/crates" / package / "Cargo.toml"
        text = manifest.read_text().replace('version = "0.1.0"', 'version = "0.1.0-pvg"', 1)
        manifest.write_text(text.replace('git = "https://github.com/steelbrain/metal2vulkan.git", rev = "9e0e99a41dc3cb8bb7e288b531f1698a79fd4b1c"', 'path = "../../../pvg-metal"'))

    patches = (
        ("reims.patch", BUILD / "reims"),
        ("openvmm.patch", SOURCE),
        ("gpu.patch", SOURCE),
        ("sound.patch", SOURCE),
        ("login.patch", SOURCE),
        ("storage.patch", SOURCE),
        ("arm64.patch", SOURCE),
        ("pvg.patch", SOURCE),
        ("pvg-metal.patch", BUILD / "pvg-metal"),
        ("reims-pvg.patch", BUILD / "pvg"),
    )
    for patch, directory in patches:
        command("patch", "--batch", "--fuzz=0", "-p1", "-i", ROOT / "native" / patch, cwd=directory)

    shutil.copytree(ROOT / "native/gpu", SOURCE / "vm/devices/mago_gpu")
    shutil.copytree(ROOT / "native/sound", SOURCE / "vm/devices/mago_sound")
    shutil.copytree(ROOT / "native/arm64", SOURCE / "openvmm/mago_arm64")
    for name in ("ovm_pixels.rs", "ovm_bridge.rs"):
        shutil.copyfile(ROOT / "native" / name, SOURCE / "vm/devices/framebuffer/src" / name)
    for name in ("ovm_display.rs", "ovm_login.rs"):
        shutil.copyfile(ROOT / "native" / name, SOURCE / "openvmm/openvmm_entry/src" / name)
    shutil.copyfile(ROOT / "native/lib.rs", SOURCE / "openvmm/openvmm/src/lib.rs")


def link(platform, library, messages, arm64_only=False):
    prefix = "x86_64-w64-mingw32-" if platform == "windows" else ""
    folder = ROOT / "native/lib" / platform
    if folder.exists():
        shutil.rmtree(folder)
    folder.mkdir(parents=True)
    archive = folder / "libopenvmm.a"
    command(prefix + "objcopy", "--remove-section=.llvmbc", "--remove-section=.llvmcmd", library, archive)
    flags = []
    directories = []
    for line in messages.splitlines():
        event = json.loads(line)
        if event["reason"] == "build-script-executed":
            directories.extend(Path(item.split("=", 1)[-1]) for item in event["linked_paths"])
        if event["reason"] == "compiler-message":
            note = event["message"]["message"]
            if note.startswith("native-static-libs:"):
                flags = note.split()[1:]
    if not flags or not all(re.fullmatch(r"-l[\w:.-]+", arg) for arg in flags):
        raise ValueError("unexpected native library flags")
    for flag in flags:
        name = flag[2:]
        names = [name[1:]] if name.startswith(":") else ["lib" + name + ".a", "lib" + name + ".dll.a"]
        candidate = next((base / leaf for base in directories for leaf in names if (base / leaf).is_file()), None)
        if candidate:
            shutil.copyfile(candidate, folder / candidate.name)
    if prefix:
        flags.append("-lgcc_eh")
    # Keep linkme device registrations even when no ordinary symbol references them.
    sections = subprocess.check_output([prefix + "objdump", "-h", archive], text=True)
    keep = set()
    member = ""
    for line in sections.splitlines():
        match = re.match(r"^(.+):\s+file format ", line)
        if match:
            member = match[1]
        elif re.match(r"^\s*\d+\s+\.?linkme_", line):
            if not member.endswith(".o") or Path(member).name != member:
                raise ValueError("unexpected archive object")
            keep.add(member)
    if not keep and not arm64_only:
        raise ValueError("missing device registrations")
    if keep:
        command(prefix + "ar", "x", archive.name, *sorted(keep), cwd=folder)
    base = "${SRCDIR}/native/lib/" + platform
    inputs = [f'"{base}/{member}"' for member in sorted(keep)]

    if platform == "windows":
        command(prefix + "windres", "-J", "rc", "-O", "coff", "-o", folder / "icon.o", input=b'1 ICON "assets/mago.ico"\n')
        inputs.append(f'"{base}/icon.o"')

    # Include the archive digest in the cgo flags so Go relinks after native changes.
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    engine = f"openvmm-{digest}"
    archive.rename(folder / f"lib{engine}.a")
    inputs.extend([f'"-L{base}"', f"-l{engine}", *flags])
    generated = "// Code generated by native/build.py. DO NOT EDIT.\n//go:build openvmm && cgo && amd64\n\npackage main\n\n// #cgo LDFLAGS: " + " ".join(inputs) + '\nimport "C"\n'
    (ROOT / f"link_{platform}.go").write_text(generated)


def report_licenses(summary, platform, selection, env):
    args = ["cargo", "tree", *selection, "--offline", "--edges", "normal", "--prefix", "none", "--format", "{p} [{l}]"]
    tree = subprocess.check_output(args, cwd=SOURCE, env=env, text=True)
    source = str(SOURCE)
    crates = {line.removesuffix(" (*)") for line in tree.splitlines() if source not in line}

    with open(summary, "a", encoding="utf-8") as report:
        print(f"### OpenVMM dependency licenses ({platform})", file=report)
        print("\n```text", *sorted(crates), "```", sep="\n", file=report)


def build(platform, arm64_only=False):
    target = "x86_64-pc-windows-gnu" if platform == "windows" else "x86_64-unknown-linux-gnu"
    output = BUILD / "target"
    env = dict(os.environ, PROTOC=shutil.which("protoc") or "protoc", CARGO_PROFILE_RELEASE_DEBUG="0",
               CARGO_PROFILE_RELEASE_LTO="off", CARGO_PROFILE_RELEASE_OPT_LEVEL="2",
               CARGO_PROFILE_RELEASE_STRIP="debuginfo")
    env.setdefault("CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER", "x86_64-w64-mingw32-gcc")

    if arm64_only:
        # Keep the software VP and devices, omit the x86 hypervisor and its
        # linkme registrations. Use the same entry point and Go supervisor.
        cmd = ["cargo", "build", "--locked", "--target", target, "--release", "--lib",
               "--target-dir", output, "-p", "mago_arm64", "--message-format=json"]
        build_events = command(*cmd, cwd=SOURCE, env=env, stdout=subprocess.PIPE).stdout.decode()
        release = output / target / "release"
        archive = release / "libarm64.a"
        cmd = ["rustc", "--edition=2024", "--target", target, "--cfg", "mago_arm64_only",
               "-C", "panic=abort", "-C", "opt-level=2", "--crate-type", "staticlib",
               "-L", f"dependency={release / 'deps'}", "-L", f"dependency={output / 'release/deps'}",
               "--extern", f"mago_arm64={release / 'libmago_arm64.rlib'}", ROOT / "native/lib.rs",
               "--print=native-static-libs", "-o", archive]
        result = command(*cmd, env=env, stderr=subprocess.PIPE, text=True)
        for note in result.stderr.splitlines():
            if note.startswith("note: native-static-libs:"):
                build_events += json.dumps({"reason": "compiler-message", "message": {"message": note[6:]}}) + "\n"
        link(platform, archive, build_events, arm64_only=True)
        return

    features = "virt_kvm,virt_whp,net_consomme,vendored_crypto"
    selection = ["--locked", "--target", target, "-p", "openvmm", "--no-default-features", "--features", features]
    args = ["--release", "--target-dir", output, "--lib", "--message-format=json", "--", "--print=native-static-libs"]
    result = command("cargo", "rustc", *selection, *args, cwd=SOURCE, env=env, stdout=subprocess.PIPE)
    link(platform, output / target / "release/libopenvmm.a", result.stdout.decode())

    if summary := os.getenv("GITHUB_STEP_SUMMARY"):
        report_licenses(summary, platform, selection, env)


def package(platform, release_tag, arm64_only=False):
    compiler = "x86_64-w64-mingw32-gcc" if platform == "windows" else "gcc"
    env = dict(os.environ, GOOS=platform, GOARCH="amd64", CGO_ENABLED="1", CC=compiler)

    checksum = hashlib.sha256((ROOT / "assets/boot.zip").read_bytes()).hexdigest()
    gpu_checksum = hashlib.sha256((ROOT / "assets/gpu.zip").read_bytes()).hexdigest()
    flags = f"-s -w -X main.bundleSHA={checksum} -X main.gpuSHA={gpu_checksum}"

    if release_tag:
        flags += f" -X main.version={release_tag[1:]}"

    suffix = ".exe" if platform == "windows" else ""
    name = f"mago-{platform}-amd64{suffix}"
    # Retain the native symbol map from the very same external link. Go's
    # stripped Windows binary alone cannot resolve a fault inside Rust.
    link_map = None
    if platform == "windows" and arm64_only:
        (ROOT / "dist").mkdir(exist_ok=True)
        link_map = Path("dist") / Path(name).with_suffix(".map")
        (ROOT / link_map).unlink(missing_ok=True)
        flags += f" -extldflags=-Wl,-Map,{link_map}"

    command("go", "build", "-buildvcs=false", "-mod=readonly", "-trimpath", "-tags=openvmm", f"-ldflags={flags}", "-o", ROOT / "dist" / name, ".", env=env)
    if link_map and not (ROOT / link_map).stat().st_size:
        raise RuntimeError("empty Windows linker map")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=("linux", "windows"))
    parser.add_argument("--arm64-only", action="store_true", help="Link only the ARM64 software VP")
    parser.add_argument("--release-tag", default="", help="Stamp a release tag, e.g. v0.3.3 (default: dev)")
    args = parser.parse_args()

    if args.release_tag and not RELEASE_TAG.fullmatch(args.release_tag):
        parser.error("expected a release tag like v0.3.3 or v0.3.3-rc.1")

    bundle = ROOT / "assets/boot.zip"
    command(sys.executable, "tools/pack.py", "--check" if bundle.exists() else "--download")
    prepare()
    build(args.platform, args.arm64_only)
    package(args.platform, args.release_tag, args.arm64_only)
