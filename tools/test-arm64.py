"""Cross-check the release guest images with Unicorn. Only used in Linux CI."""
from pathlib import Path
import struct
import subprocess
import sys

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MODE_ARM, UC_PROT_EXEC, UC_PROT_READ, Uc
from unicorn.arm64_const import UC_ARM64_REG_X0

WORKLOADS = ("registers", "split", "memory", "branches", "calls", "mixed")
RODATA = 0x3000
DATA = 0x4000
RAM_SIZE = 0x8000
UART = 0x09000000
SEED = 0x0123456789ABCDEF
HVC = b"\x02\x00\x00\xd4"
SYSTEM_OFF = 0x84000008


def reference(folder, name, iterations):
    filename = "probe.bin" if name == "registers" else f"{name}.bin"
    image = (folder / filename).read_bytes()
    cpu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    cpu.mem_map(0, RAM_SIZE)
    cpu.mem_write(0, image)
    cpu.mem_write(RODATA, (folder / "greeting.bin").read_bytes())
    cpu.mem_protect(0, DATA, UC_PROT_READ | UC_PROT_EXEC)
    cpu.mem_write(DATA, struct.pack("<QQ", iterations, SEED))
    cpu.mem_map(UART, 4096)
    cpu.mem_write(UART + 0xfe0, b"\x11")

    serial = bytearray()
    instructions = 0
    halted = False

    def write(_cpu, _access, _address, _size, value, _data):
        serial.append(value)

    def step(cpu, pc, size, _data):
        nonlocal instructions, halted
        instructions += 1

        if image[pc:pc + size] == HVC:
            halted = cpu.reg_read(UC_ARM64_REG_X0) == SYSTEM_OFF
            cpu.emu_stop()

    cpu.hook_add(UC_HOOK_MEM_WRITE, write, begin=UART, end=UART + 3)
    cpu.hook_add(UC_HOOK_CODE, step)
    cpu.emu_start(0, len(image), count=64 * iterations + 1024)

    if not halted or serial != b"Hello from ARM64!\n":
        raise RuntimeError(f"{name} did not complete under Unicorn")

    return instructions, struct.unpack("<Q", cpu.mem_read(DATA + 16, 8))[0]


def probe_results(output):
    results = {}

    for line in output.splitlines():
        fields = line.split()
        if fields and fields[0] in WORKLOADS:
            instructions, _, checksum = fields[-3:]
            results[fields[0]] = int(instructions), int(checksum, 16)

    return results


def verify(executable, folder):
    for iterations in (1, 257, 4097):
        output = subprocess.check_output([executable, "probe-arm64", "--iterations", str(iterations)], text=True)
        actual = probe_results(output)

        for name in WORKLOADS:
            expected = reference(folder, name, iterations)
            result = actual.get(name)
            if result != expected:
                raise RuntimeError(f"{name} ({iterations} iterations): mago {result}, Unicorn {expected}")

        print(f"Unicorn matched all {len(WORKLOADS)} checksums and instruction counts (n={iterations})")


if __name__ == "__main__":
    exe, guests = sys.argv[1:]
    verify(exe, Path(guests))
