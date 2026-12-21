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
        umount "$target" && rmdir "$target" || true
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
        ro) flag=-r ;;
        rw) flag= ;;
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

    # Check the mounted filesystem itself before releasing the job.
    mount | awk -v path="$target" -v mode="$mode" '
        index($0, " on " path " (") {
            ro = ($0 ~ /, read-only[,)]/)
            if ($0 ~ /\(virtiofs[,)]/ && ro == (mode == "ro")) found = 1
            else print $0 > "/dev/stderr"
        }
        END { exit !found }
    ' || fail "Expected a $mode VirtioFS mount at $target"
done

trap - EXIT HUP INT TERM
