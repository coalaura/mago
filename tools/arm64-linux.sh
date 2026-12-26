#!/usr/bin/env bash
# Build the two test kernels and a static BusyBox userspace. Guest files are
# test inputs only. The mago executable has no runtime toolchain dependency.
set -euo pipefail

tools=$(dirname "$(realpath "$0")")
out=$(realpath -m "${1:-.build/arm64}")
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Optional local archives allow a fully offline rebuild.
kernel=$(realpath -m "${2:-$tmp/linux-6.12.tar.xz}")
musl=$(realpath -m "${3:-$tmp/musl-1.2.5.tar.gz}")
busybox=$(realpath -m "${4:-$tmp/busybox-1.37.0.tar.bz2}")

fetch() {
    local archive=$1 url=$2 checksum=$3

    if [[ ! -f $archive ]]; then
        curl -fsSL --retry 3 "$url" -o "$archive"
    fi

    printf '%s  %s\n' "$checksum" "$archive" | sha256sum -c -
    tar -C "$tmp" -xf "$archive"
}

fetch "$kernel" https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.tar.xz \
    b1a2562be56e42afb3f8489d4c2a7ac472ac23098f1ef1c1e40da601f54625eb
fetch "$musl" https://deb.debian.org/debian/pool/main/m/musl/musl_1.2.5.orig.tar.gz \
    a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4
fetch "$busybox" https://busybox.net/downloads/busybox-1.37.0.tar.bz2 \
    3311dff32e746499f4df0d5df04d7eb396382d7e108bb9250e7b519b837043a4

export SOURCE_DATE_EPOCH=1731801600 TZ=UTC
jobs=${JOBS:-$(nproc)}

cd "$tmp/linux-6.12"
export ARCH=arm64 LLVM=1 KBUILD_BUILD_USER=mago KBUILD_BUILD_HOST=arm64
export KBUILD_BUILD_TIMESTAMP='2024-11-17 00:00:00 UTC'
# GNU ld resolves the forward references in the 16 KiB linker script.
export LD=aarch64-linux-gnu-ld

make -s tinyconfig
scripts/config \
    -e PRINTK -e TTY -e SERIAL_AMBA_PL011 -e SERIAL_AMBA_PL011_CONSOLE \
    -e SERIAL_EARLYCON -e OF -e ARM_AMBA -e ARM_GIC_V3 -e BLK_DEV_INITRD \
    -e RD_GZIP -e BINFMT_ELF -e BINFMT_SCRIPT -e FUTEX -e PROC_FS -e SYSFS \
    -e DEVTMPFS -e TMPFS -e SHMEM -e POSIX_TIMERS -e KALLSYMS -e EXPERT \
    -e MULTIUSER -d RANDOMIZE_BASE -d ARM64_PTR_AUTH -d ARM64_BTI \
    -d ARM64_SVE -d ARM64_SME -d ARM64_MTE -d ARM64_LSE_ATOMICS \
    -d COMPAT -d EFI -d ACPI -d MODULES -d PCI -d STACKPROTECTOR \
    -d WERROR -d UNMAP_KERNEL_AT_EL0 -d ARM64_PAN -d SECURITY -d ARM64_HW_AFDBM

build_kernel() {
    local page_size=$1 suffix=$2

    make -s LD="$LD" olddefconfig
    grep -qx "CONFIG_ARM64_${page_size}K_PAGES=y" .config
    make -s LD="$LD" -j"$jobs" Image

    cp arch/arm64/boot/Image "$out/Image$suffix"
    cp .config "$out/config$suffix"
}

scripts/config -e ARM64_4K_PAGES -d ARM64_VA_BITS_52 -e ARM64_VA_BITS_48
build_kernel 4 ''

scripts/config -d ARM64_4K_PAGES -e ARM64_16K_PAGES -d ARM64_VA_BITS_48 -e ARM64_VA_BITS_47
build_kernel 16 -16k

unset LLVM LD
export SYSROOT="$tmp/sysroot"
export GCC_DIR="${GCC_DIR:-$(dirname "$(aarch64-linux-gnu-gcc -print-libgcc-file-name)")}"
export CROSS_HEADERS="${CROSS_HEADERS:-/usr/aarch64-linux-gnu/include}"

cd "$tmp/musl-1.2.5"
CC='clang --target=aarch64-linux-musl' AR=llvm-ar RANLIB=llvm-ranlib LIBCC=-lgcc \
    CFLAGS='-O2 -fno-vectorize -fno-slp-vectorize' \
    ./configure --prefix=/usr --target=aarch64-linux-musl --disable-shared --disable-wrapper
make -s -j"$jobs"
make -s install DESTDIR="$SYSROOT"

cat > "$tmp/cc" <<'CC'
#!/bin/sh
exec clang --target=aarch64-linux-musl --sysroot="$SYSROOT" -fuse-ld=lld \
    -B"$GCC_DIR" -L"$GCC_DIR" -idirafter "$CROSS_HEADERS" \
    -Qunused-arguments -Wno-ignored-optimization-argument \
    -fno-vectorize -fno-slp-vectorize -mno-outline-atomics "$@"
CC
chmod +x "$tmp/cc"

cd "$tmp/busybox-1.37.0"
make -s allnoconfig >/dev/null

applets=(
    CAT CP CUT DATE DD ECHO ENV FALSE FREE GREP HALT HEAD HOSTNAME LS MKDIR MOUNT MV OD
    POWEROFF PRINTF PS PWD REBOOT RM SLEEP SORT STTY SYNC TAIL TEE TEST TOUCH TR TRUE UMOUNT UNAME UNIQ WC
)
options=(
    STATIC BUSYBOX SH_IS_ASH ASH ASH_ECHO ASH_PRINTF ASH_TEST ASH_ALIAS ASH_EXPAND_PRMT
    ASH_INTERNAL_GLOB FEATURE_SH_MATH FEATURE_SH_MATH_64 TEST1 TEST2
)
for option in "${options[@]}" "${applets[@]}"; do
    sed -i "s/^# CONFIG_${option} is not set/CONFIG_${option}=y/" .config
done

make -s oldconfig </dev/null >/dev/null
make -s -j"$jobs" CC="$tmp/cc" AR=llvm-ar NM=llvm-nm LD=ld.lld STRIP=llvm-strip
cp .config "$out/busybox.config"

"$tmp/cc" -static -O2 "$tools/arm64-check.c" -o check
cp "$tools/arm64-init.sh" init.sh

cat > files <<'LIST'
dir /dev 755 0 0
nod /dev/console 600 0 0 c 5 1
nod /dev/null 666 0 0 c 1 3
dir /bin 755 0 0
dir /tmp 1777 0 0
dir /proc 555 0 0
dir /sys 555 0 0
file /init init.sh 755 0 0
file /bin/busybox busybox 755 0 0
file /bin/check check 755 0 0
LIST

for applet in sh ash "${applets[@]}"; do
    echo "slink /bin/${applet,,} busybox 777 0 0" >> files
done

cpio="$tmp/linux-6.12/usr/gen_init_cpio"
"$cpio" -t 0 files > "$out/initramfs.cpio"
echo 'dir /interactive 755 0 0' >> files
"$cpio" -t 0 files > "$out/shell.cpio"
