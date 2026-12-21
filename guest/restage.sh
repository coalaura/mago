# Only the original blank APFS volume recorded after formatting may be reused.
# store.sh has already checked the physical store UUID and parent disk capacity.
state VOLUME
c="$work/containers"
dev=$(get "$c" "$container.0.DeviceIdentifier")
printf '%s\n' "$dev" | grep -Eq '^disk[0-9]+s[0-9]+$' || exit 1
test "$(get "$c" "$container.0.Name")" = "Macintosh HD"
test "$(get "$c" "$container.0.APFSVolumeUUID" | tr '[:lower:]' '[:upper:]')" = "@VOLUME@"
if get "$c" "$container.0.Roles.0" >/dev/null 2>&1 ||
   get "$c" "$container.1.DeviceIdentifier" >/dev/null 2>&1; then
    echo "Expected a single APFS volume with no role. Refusing to stage."
    exit 1
fi
state MOUNT
vol="/Volumes/Macintosh HD"
if [ ! -d "$vol" ]; then diskutil mount "/dev/$dev"; fi
diskutil info -plist "$vol" >"$work/mount"
test "$(get "$work/mount" DeviceIdentifier)" = "$dev"
test "$(get "$work/mount" MountPoint)" = "$vol"
test "$(get "$work/mount" VolumeUUID | tr '[:lower:]' '[:upper:]')" = "@VOLUME@"
test ! -e "$vol/macOS Install Data"
test ! -e "$vol/System/Library/CoreServices/SystemVersion.plist"
test ! -e "$vol/private/var/db/.AppleSetupDone"
state REUSED
