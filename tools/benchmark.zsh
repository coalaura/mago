#!/bin/zsh -f
# Run only inside a fresh mago benchmark workspace. Times exclude SSH setup.
emulate -L zsh
setopt ERR_EXIT NO_UNSET PIPE_FAIL
export LC_ALL=C PATH=/usr/bin:/bin:/usr/sbin:/sbin
unset DEVELOPER_DIR SDKROOT
zmodload zsh/datetime
umask 077
action=$1
workers=$2
size=$3
compiler=${4:-}
sdk=${5:-}
if [[ -n $compiler && ( ! -x $compiler || ! -d $sdk ) ]]; then
    print -u2 -r -- "Invalid macOS toolchain: compiler=$compiler sdk=$sdk"
    exit 1
fi
typeset -i units=24 entries=512
typeset -F 9 started

elapsed() {
    printf '%s %.9f\n' "$1" "$((EPOCHREALTIME-started))"
}

# Explicit wait for every worker. Bare wait would lose individual failures.
join_workers() {
    local pid
    for pid in "$@"; do
        wait "$pid" || return 1
    done
}

prepare_build() {
    mkdir -p project
    local i
    {
        for ((i=1;i<=units;i++)); do
            print -r -- "extern unsigned f$i(unsigned);"
        done
        print -r -- 'int main(void) { unsigned sum = 0;'
        for ((i=1;i<=units;i++)); do
            print -r -- "sum += f$i($i);"
        done
        print -r -- 'return sum == 0; }'
    } >project/main.c
    for ((i=1;i<=units;i++)); do
        cat >project/u$i.c <<EOF
unsigned f$i(unsigned x) {
    for (unsigned j = 0; j < 256; ++j) {
        x = (x ^ (x >> 7)) * 1664525u + $i + j;
        x = (x << 9) | (x >> 23);
    }
    return x;
}
EOF
    done
}

build_project() {
    local i
    local -a pids
    mkdir obj
    for ((i=1;i<=units;i++)); do
        "$compiler" -isysroot "$sdk" -O2 -c project/u$i.c -o obj/u$i.o &
        pids+=($!)
        if (( ${#pids} == workers )); then
            join_workers "${pids[@]}"
            pids=()
        fi
    done
    join_workers "${pids[@]}"
    "$compiler" -isysroot "$sdk" -O2 project/main.c obj/*.o -o obj/program
    ./obj/program
}

if [[ $action == prepare ]]; then
    [[ $(wc -c <payload) -eq $((size*1048576)) ]]
    if [[ -n $compiler ]]; then prepare_build; fi
    exit 0
fi
[[ $action == sample ]]
typeset -a pids
started=$EPOCHREALTIME
gzip -6 -c <payload >/dev/null
elapsed single
started=$EPOCHREALTIME
for ((i=0;i<workers;i++)); do
    gzip -6 -c <payload >/dev/null &
    pids+=($!)
done
join_workers "${pids[@]}"
elapsed parallel

# Buffered copy into a new guest file, then a warm read. No flush or cache eviction.
started=$EPOCHREALTIME
dd if=payload of=copy bs=1048576 2>dd.log
elapsed copy
[[ $(wc -c <copy) -eq $((size*1048576)) ]]
started=$EPOCHREALTIME
dd if=copy of=/dev/null bs=1048576 2>dd.log
elapsed read
cmp -s payload copy
rm copy

mkdir small
started=$EPOCHREALTIME
for ((i=1;i<=entries;i++)); do
    print -r -- "entry $i" >small/f$i
done
elapsed create
rm -r small

if [[ -n $compiler ]]; then
    started=$EPOCHREALTIME
    build_project
    elapsed build
    rm -r obj
fi
