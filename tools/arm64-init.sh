#!/bin/sh
set -eu
export PATH=/bin

test "$$" = 1
echo 'Hello from Linux ARM64 PID 1'

mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t tmpfs tmpfs /tmp

test "$(uname -m)" = aarch64
/bin/check

printf 'alpha\nbeta\n' > /tmp/input
cat /tmp/input | tr 'abcdefghijklmnopqrstuvwxyz' 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' > /tmp/output
test "$(cat /tmp/output)" = "$(printf 'ALPHA\nBETA\n')"

sh -c 'exit 37' || status=$?
test "$status" = 37
echo 'BusyBox process, pipe and tmpfs checks passed'

if [ -e /interactive ]; then
    echo 'ARM64 shell ready. Type exit to power off.'
    stty -echo
    PS1='# ' sh -i || true
fi

poweroff -f
