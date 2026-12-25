#!/usr/bin/env bash
# Build the test guest on Linux. No kernel changes, cross sysroot or emulator.
set -euo pipefail

out=$(realpath -m "${1:-.build/arm64}")
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

archive=${2:-"$tmp/linux-6.12.tar.xz"}
if [[ $# -lt 2 ]]; then
    curl -fsSL --retry 3 https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.tar.xz -o "$archive"
fi
echo "b1a2562be56e42afb3f8489d4c2a7ac472ac23098f1ef1c1e40da601f54625eb  $archive" | sha256sum -c -
tar -C "$tmp" -xJf "$archive"
cd "$tmp/linux-6.12"

export ARCH=arm64 LLVM=1 KBUILD_BUILD_USER=mago KBUILD_BUILD_HOST=arm64
export KBUILD_BUILD_TIMESTAMP='2024-11-17 00:00:00 UTC'
make -s tinyconfig
scripts/config \
    -e PRINTK -e TTY -e SERIAL_AMBA_PL011 -e SERIAL_AMBA_PL011_CONSOLE \
    -e SERIAL_EARLYCON -e OF -e ARM_AMBA -e ARM_GIC_V3 -e BLK_DEV_INITRD \
    -e RD_GZIP -e BINFMT_ELF -e BINFMT_SCRIPT -e FUTEX -e PROC_FS -e SYSFS \
    -e DEVTMPFS -e TMPFS -e SHMEM -e POSIX_TIMERS -e KALLSYMS -e EXPERT \
    -e ARM64_4K_PAGES -d RANDOMIZE_BASE -d ARM64_PTR_AUTH -d ARM64_BTI \
    -d ARM64_SVE -d ARM64_SME -d ARM64_MTE -d KERNEL_MODE_NEON \
    -d ARM64_LSE_ATOMICS -d COMPAT -d EFI -d ACPI -d MODULES -d PCI \
    -d STACKPROTECTOR -d WERROR -d UNMAP_KERNEL_AT_EL0 -d ARM64_PAN \
    -d SECURITY -d ARM64_HW_AFDBM
make -s olddefconfig
make -s -j"${JOBS:-$(nproc)}" Image
cp arch/arm64/boot/Image "$out/Image"
cp .config "$out/config"

# Only PID 1 prints the marker. Linux handles getpid, write and reboot.
clang --target=aarch64-none-elf -c -x assembler -o init.o - <<'ASM'
.text
.global _start
_start:
    mov x8, #172
    svc #0
    cmp x0, #1
    b.ne fail

    adr x1, message
    mov x2, #(end - message)
    mov x8, #64
    svc #0
    cmp x0, x2
    b.ne fail

    ldr w0, =0xfee1dead
    ldr w1, =0x28121969
    ldr w2, =0x4321fedc
    mov x3, #0
    mov x8, #142
    svc #0
fail:
    brk #0
message:
    .ascii "Hello from Linux ARM64 PID 1\n"
end:
ASM
ld.lld -m aarch64elf -static -o test-init init.o
usr/gen_init_cpio -t 0 - > "$out/initramfs.cpio" <<'LIST'
dir /dev 755 0 0
nod /dev/console 600 0 0 c 5 1
file /init test-init 755 0 0
LIST
