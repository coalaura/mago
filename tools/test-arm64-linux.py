"""Boot both page sizes and exercise interactive PL011 input on the host build."""
from pathlib import Path
import subprocess
import sys


def read_prompt(guest):
    output = bytearray()
    while not output.endswith(b"\n# "):
        byte = guest.stdout.read(1)
        if not byte or len(output) >= 65536:
            guest.kill()
            raise RuntimeError(f"No shell prompt in {output[-500:]!r}")

        output.extend(byte)

    return output


def boot(exe, folder, kernel, page_size, shell=False):
    image = folder / kernel
    initrd = folder / ("shell.cpio" if shell else "initramfs.cpio")
    args = [exe, "arm64", "--kernel", image, "--initrd", initrd]
    expected = [
        "Hello from Linux ARM64 PID 1",
        f"Linux page size {page_size}",
        "SIMD task switch passed",
        "BusyBox process, pipe and tmpfs checks passed",
    ]

    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as guest:
        output = read_prompt(guest) if shell else bytearray()
        if shell:
            # The echoed command cannot match the expected output.
            guest.stdin.write(b"echo guest-$(uname -m)\r\ncat /tmp/output\r\nexit\r\n")
            expected.extend(["guest-aarch64", "ALPHA\nBETA"])

        try:
            remaining, _ = guest.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            guest.kill()
            raise

    output.extend(remaining)
    text = output.decode().replace("\r", "")
    print(text)

    if guest.returncode or "PSCI SYSTEM_OFF" not in text:
        raise RuntimeError(f"{kernel} did not power off cleanly")

    for marker in expected:
        if marker not in text:
            raise RuntimeError(f"{kernel} missing {marker!r}")


if __name__ == "__main__":
    exe, folder = (Path(arg).resolve() for arg in sys.argv[1:])
    boot(exe, folder, "Image", 4096)
    boot(exe, folder, "Image-16k", 16384)
    boot(exe, folder, "Image-16k", 16384, shell=True)
