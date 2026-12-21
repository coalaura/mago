#!/bin/zsh -f
emulate -L zsh
setopt ERR_EXIT NO_UNSET PIPE_FAIL
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin
unset DEVELOPER_DIR SDKROOT
workers=$(sysctl -n hw.logicalcpu)
size=16
compiler=$(xcrun --sdk macosx --find clang)
sdk=$(xcrun --sdk macosx --show-sdk-path)
dd if=/dev/urandom of=payload bs=1048576 count=$size 2>/dev/null
args=("$workers" "$size" "$compiler" "$sdk")
/bin/zsh -f benchmark.zsh prepare "${args[@]}"
/bin/zsh -f benchmark.zsh sample "${args[@]}" >/dev/null
printf 'sample,cpus,metric,seconds\n'
for i in 1 2 3; do
    /bin/zsh -f benchmark.zsh sample "${args[@]}" | awk -v n=$i -v c=$workers '{print n "," c "," $1 "," $2}'
done
