#!/bin/sh
set -eu
base=/Library/Mago
if [ ! -f "$base/host" ]; then
    /usr/bin/ssh-keygen -q -t ed25519 -N '' -f "$base/host"
fi
/usr/sbin/sshd -t -f "$base/sshd.conf"
exec /usr/sbin/sshd -D -e -f "$base/sshd.conf"
