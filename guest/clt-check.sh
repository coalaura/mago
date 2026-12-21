#!/bin/bash
# Unprivileged. Avoid calling the developer tool shims before checking the selection.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
unset DEVELOPER_DIR SDKROOT
if ! developer=$(/usr/bin/xcode-select -p 2>/dev/null) || [[ ! -d "$developer" ]]; then
    echo mago-clt-unavailable
    exit 0
fi
if ! sdk=$(/usr/bin/xcrun --sdk macosx --show-sdk-path) || [[ ! -d "$sdk" ]]; then
    echo "CLT | No macOS SDK found under $developer" >&2
    exit 1
fi
if ! compiler=$(/usr/bin/xcrun --sdk macosx --find clang) || [[ ! -x "$compiler" ]]; then
    echo "CLT | No executable Clang found under $developer" >&2
    exit 1
fi
umask 077
work=$(mktemp -d /private/tmp/mago-clt.XXXXXXXX)
trap 'rm -rf "$work"' EXIT
trap 'exit 1' HUP INT TERM
printf '%s\n' '#include <stdio.h>' 'int main(void) { return puts("mago-clt-ok") < 0; }' >"$work/check.c"
if ! "$compiler" -isysroot "$sdk" -O2 "$work/check.c" -o "$work/check"; then
    echo "CLT | Compile or link failed with $compiler and SDK $sdk" >&2
    for file in usr/include/stdio.h usr/lib/libSystem.tbd; do
        if [[ ! -r "$sdk/$file" ]]; then echo "CLT | Missing or unreadable: $sdk/$file" >&2; fi
    done
    exit 1
fi
[[ $("$work/check") == mago-clt-ok ]]
version=$("$compiler" --version)
printf '%s\n' "$developer" "$sdk" "$compiler" "${version%%$'\n'*}" mago-clt-ok
