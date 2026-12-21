#!/bin/sh
# One RunAtLoad job per locally built Recovery disk. No GUI session required.
set -eu
export LC_ALL=C
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
v=/Volumes/MAGOTOOLS
announce() { printf 'MAGO1 @NONCE@ %s\n' "$1"; }
trap 'trap - EXIT; announce FAILEDBOOT; sync; shutdown -h now' EXIT
announce LAUNCHD
test "$(id -u)" = 0
for tool in diskutil plutil dd tar sync shutdown; do
    command -v "$tool" >/dev/null || { announce FAILEDTOOLS; exit 1; }
done
get() {
    if value=$(plutil -extract "$2" raw -o - "$1" 2>/dev/null); then
        printf '%s\n' "$value"
    else
        key=$(printf '%s' "$2" | tr . :)
        /usr/libexec/PlistBuddy -c "Print :$key" "$1"
    fi
}
work=$(mktemp -d /tmp/mago.XXXXXXXX)
# A disk label alone is insufficient. Verify the partition UUID and the
# per-boot tag, and never evaluate a script discovered on a mounted disk.
attempt=0
while :; do
    if [ ! -f "$v/JOB.ID" ]; then
        diskutil mount MAGOTOOLS >/dev/null 2>&1 || true
    fi
    if [ -f "$v/JOB.ID" ] && diskutil info -plist "$v" >"$work/tools" 2>/dev/null; then
        guid=$(get "$work/tools" DiskUUID 2>/dev/null || true)
        if [ "$(printf '%s' "$guid" | tr '[:lower:]' '[:upper:]')" != "@TOOLS@" ] ||
           [ "$(cat "$v/JOB.ID")" != "@NONCE@" ] || [ ! -f "$v/STATUS.BIN" ]; then
            announce FAILEDIDENTITY
            exit 1
        fi
        break
    fi
    attempt=$((attempt+1))
    [ "$attempt" -lt 90 ] || { announce FAILEDMOUNT; exit 1; }
    sleep 1
done
# No retry of any operation after dispatch, even if launchd restarts us.
mkdir /tmp/mago-@NONCE@ || { announce DUPLICATE; exit 1; }
cd "$v"
state() {
    previous="$1"
    announce "$1"
    printf 'MAGO1 @NONCE@ %-24s\n' "$1" | dd of="$v/STATUS.BIN" conv=notrunc bs=512 2>/dev/null
    sync
}
# Only discovery retries. Never retry a task or an ambiguous match.
find_partition() {
    wanted=$1
    tries=0
    while :; do
        found=
        for devpath in /dev/disk*s*; do
            diskutil info -plist "$devpath" >"$work/current" 2>/dev/null || continue
            id=$(get "$work/current" DiskUUID 2>/dev/null || true)
            [ "$(printf '%s' "$id" | tr '[:lower:]' '[:upper:]')" = "$wanted" ] || continue
            [ -z "$found" ] || { echo "Duplicate partition identity"; exit 1; }
            found=$devpath
            cp "$work/current" "$work/part"
        done
        [ -z "$found" ] || return 0
        tries=$((tries+1))
        [ "$tries" -lt 30 ] || { echo "No matching mago partition"; exit 1; }
        sleep 1
    done
}
previous=START
trap 'trap - EXIT; set +e; state "FAILED$previous"; sync; shutdown -h now' EXIT
state RECOVERY
@TASK@
trap - EXIT
