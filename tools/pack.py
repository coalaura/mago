"""Build the boot bundle from pinned releases and local sources, or check it offline."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import subprocess
import tarfile
import time
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
BUNDLE = ROOT / "assets/boot.zip"
PINS = ROOT / "assets/pins.json"
EDITS = ROOT / "assets/eom.json"
MU = "mu-msvm-26.0.62-x64-legacy.tar.gz"
HYPERV = "MacHyperVSupportMonterey"
DRIVER = f"boot/EFI/OC/Kexts/{HYPERV}.kext/Contents/MacOS/{HYPERV}"


def sha(data):
    return hashlib.sha256(data).hexdigest()


LOADERS = {
    "probe/EFI/OVM/PROBE.EFI": "BOOTX64.EFI",
    "standard/EFI/BOOT/BOOTX64.EFI": "standard.efi",
    "gop/EFI/BOOT/BOOTX64.EFI": "loader.efi",
}


def source_hash():
    efi = ROOT / "native/efi"
    paths = [PINS, EDITS, Path(__file__).resolve(), efi / "Makefile", *efi.rglob("*.c"), *efi.rglob("*.h")]
    return sha("".join(sha(path.read_bytes()) for path in sorted(paths)).encode()).encode()


def local_files():
    files = {
        "common/EFI/OC/ACPI/OVM.aml": "assets/marker.aml",
        "probe/EFI/OC/config.plist": "assets/probe.plist",
        "boot/EFI/OC/config.plist": "assets/config.plist",
        "amd/EFI/OC/Kexts/OvmMce.kext/Contents/Info.plist": "assets/mce.plist",
        "THIRD_PARTY_NOTICES.txt": "THIRD_PARTY_NOTICES.txt",
    }
    for pattern in ("guest/*.sh", "guest/sshd.conf", "assets/*.PLS", "assets/SOLID.PNG"):
        for path in ROOT.glob(pattern):
            name = path.relative_to(ROOT).as_posix()
            files[name] = name
    return {name: (ROOT / source).read_bytes() for name, source in files.items()}


def sources():
    archives = {
        MU: {"MSVM.fd": "FV/MSVM.fd"},
        "oc.zip": {
            "probe/EFI/BOOT/BOOTX64.EFI": "X64/EFI/BOOT/BOOTx64.efi",
            "probe/EFI/OC/OpenCore.efi": "X64/EFI/OC/OpenCore.efi",
        },
        "debug.zip": {
            "boot/EFI/OC/OpenCore.efi": "X64/EFI/OC/OpenCore.efi",
            "boot/EFI/OC/Drivers/OpenRuntime.efi": "X64/EFI/OC/Drivers/OpenRuntime.efi",
            "boot/EFI/OC/Drivers/OpenHfsPlus.efi": "X64/EFI/OC/Drivers/OpenHfsPlus.efi",
            "amd-headless/EFI/OC/ACPI/HVPLUG.aml": "Docs/AcpiSamples/Binaries/SSDT-HV-PLUG.aml",
        },
    }
    for name in ("Lilu", "VirtualSMC", HYPERV):
        archive = "MacHyperVSupport-debug.zip" if name == HYPERV else name + ".zip"
        entries = archives[archive] = {}
        for leaf in ("Info.plist", "MacOS/" + name):
            path = f"{name}.kext/Contents/{leaf}"
            entries["boot/EFI/OC/Kexts/" + path] = path if name == "Lilu" else "Kexts/" + path
    return archives


def patch_driver(original):
    if sha(original) != "29eeb86e84ef8e8fe8c6f7345b670c812c3fa6c445ca3ae25202927ba0830024":
        raise ValueError("unexpected input driver")
    data = bytearray(original)
    for offset, value in json.loads(EDITS.read_bytes()).items():
        start, patch = int(offset), bytes.fromhex(value)
        if start < 0 or start + len(patch) > len(data):
            raise ValueError("invalid driver patch")
        data[start:start + len(patch)] = patch
    if sha(data) != "52fa54aa832f8005efd4301a773127b4478c742cfd749c99fac9acca4d798997":
        raise ValueError("EOM verification failed")
    return bytes(data)


def download(url):
    for attempt in range(3):
        try:
            with urllib.request.urlopen(url, timeout=90) as response:
                return response.read((32 << 20) + 1)
        except OSError:
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def prepare(directory, archives):
    pins = json.loads(PINS.read_bytes())
    if pins.keys() != archives.keys():
        raise ValueError("archive list differs from assets/pins.json")
    files = {}
    for name, members in archives.items():
        pin = pins[name]
        if directory is None:
            print(f"Fetching {name}", flush=True)
            data = download(pin["url"])
        else:
            data = (directory / name).read_bytes()
        if sha(data) != pin["digest"]:
            raise ValueError(f"{name} checksum mismatch")
        if name == MU:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
                files["MSVM.fd"] = archive.extractfile(members["MSVM.fd"]).read()
        else:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for target, source in members.items():
                    files[target] = archive.read(source)
    files[DRIVER] = patch_driver(files[DRIVER])
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true", help="check the bundle without network access")
    mode.add_argument("--from", dest="directory", type=Path, help="rebuild from six local archives named as in assets/pins.json")
    mode.add_argument("--download", action="store_true", help="rebuild from the pinned upstream releases")
    args = parser.parse_args()
    files, archives = local_files(), sources()
    inputs = source_hash()
    if args.check:
        with zipfile.ZipFile(BUNDLE) as bundle:
            expected = set(files).union(LOADERS, *archives.values())
            if bundle.comment != inputs or bundle.namelist() != sorted(expected) or bundle.testzip():
                raise ValueError("boot bundle is damaged or out of date")
            for name, data in files.items():
                if bundle.read(name) != data:
                    raise ValueError(f"repack the stale boot entry {name}")
    else:
        efi = ROOT / "native/efi"
        subprocess.run(["make", "-s", "-B", "all"], cwd=efi, check=True)
        for target, name in LOADERS.items():
            files[target] = (efi / name).read_bytes()
        files.update(prepare(args.directory, archives))
        temp = BUNDLE.with_suffix(".tmp")
        with zipfile.ZipFile(temp, "w") as bundle:
            bundle.comment = inputs
            for name, data in sorted(files.items()):
                entry = zipfile.ZipInfo(name)
                entry.create_system = 3
                entry.external_attr = 0o100644 << 16
                bundle.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        temp.replace(BUNDLE)
    print(f"{BUNDLE.name}  {BUNDLE.stat().st_size} bytes  SHA-256 {sha(BUNDLE.read_bytes())}")


if __name__ == "__main__":
    main()
