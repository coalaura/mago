#!/bin/sh
# Invoked via sudo on the authenticated guest. Only per-boot device tags
# arrive here, never host paths or guest-selected mount points.
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
exec </dev/null
umask 022

fail() {
    echo "$*" >&2
    exit 1
}

[ -x /sbin/mount_virtiofs ] || fail 'This guest lacks /sbin/mount_virtiofs.'
mounted=
pending=
cleanup() {
    if [ -n "$pending" ]; then rmdir "$pending" 2>/dev/null || true; fi
    for target in $mounted; do
        # macOS can remove the directory as part of unmounting /Volumes.
        if umount "$target" && [ -d "$target" ]; then
            rmdir "$target" || true
        fi
    done
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

while [ "$#" -gt 0 ]; do
    mode=$1
    tag=$2
    shift 2
    case "$tag" in
        *[!a-z0-9_-]*|'') fail 'Invalid VirtioFS tag' ;;
        mago-[a-z]*) ;;
        *) fail 'Invalid VirtioFS tag' ;;
    esac
    case "$mode" in
        ro) flag=-r; access=read-only ;;
        rw) flag=; access=read-write ;;
        *) fail 'Invalid VirtioFS access mode' ;;
    esac

    target=/Volumes/$tag
    # A previous shutdown can leave an empty root-owned directory behind.
    [ ! -L "$target" ] || fail "Refusing symlink at $target"
    if [ -e "$target" ]; then
        [ "$(stat -f %u "$target")" = 0 ] && rmdir "$target" || fail "Mount point in use: $target"
    fi
    mkdir "$target"
    pending=$target
    if ! /sbin/mount_virtiofs $flag -u "$SUDO_UID" -g "$SUDO_GID" "$tag" "$target"; then
        # The device disappears at power-off. Capture its driver binding now.
        ioreg -p IOService -w 0 2>/dev/null |
            awk '/AppleACPIPCI|AppleVirtIO|pci1af4|[Vv]irtio[Ff][Ss]/ && ++n <= 16' >&2
        fail "Cannot mount VirtioFS tag $tag. Check AppleVirtIO and PCI discovery in the guest."
    fi
    mounted="$target $mounted"
    pending=

    # Tahoe reports AppleVirtIOFS. Match the filesystem and flags only
    # in the option list for this exact mount point.
    mount | awk -v path="$target" -v mode="$mode" '
        BEGIN { marker = " on " path " (" }
        {
            start = index($0, marker)
            if (!start) next

            matches++
            options = substr($0, start + length(marker))
            if (!sub(/\)$/, "", options)) next

            count = split(options, flags, /,[[:space:]]*/)
            filesystem = tolower(flags[1])
            readOnly = 0

            for (field = 2; field <= count; field++) {
                if (flags[field] == "read-only") readOnly = 1
            }

            virtio = filesystem == "applevirtiofs" || filesystem == "virtiofs"
            valid = virtio && readOnly == (mode == "ro")
            if (!valid) print $0 > "/dev/stderr"
        }
        END { exit !(matches == 1 && valid) }
    ' || fail "Expected a $access VirtioFS mount at $target"
done

trap - EXIT HUP INT TERM
