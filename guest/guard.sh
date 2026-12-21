# Match a newly created single-partition GPT by UUID. Never use a LUN ordinal.
state FINDING
find_partition "@UUID@"
state MATCHED
[ "$(get "$work/part" VolumeName)" = MAGONEW ] || exit 1
disk=$(get "$work/part" ParentWholeDisk)
printf '%s\n' "$disk" | grep -Eq '^disk[0-9]+$' || exit 1
[ "$found" = "/dev/$disk"s1 ] || exit 1
[ "$(get "$work/part" DeviceIdentifier)" = "$disk"s1 ] || exit 1
state SIZING
diskutil info -plist "/dev/$disk" >"$work/disk"
[ "$(get "$work/disk" TotalSize)" = "@BYTES@" ] || exit 1
state LAYOUT
[ "$(get "$work/disk" DeviceIdentifier)" = "$disk" ] || exit 1
[ "$(get "$work/disk" Content)" = GUID_partition_scheme ] || exit 1
# Recovery can omit Whole. Prove the parent -> only child relationship
# independently and reject contradictory flags on versions that emit them.
for field in Whole WholeDisk; do
    if flag=$(get "$work/disk" "$field" 2>/dev/null); then
        case "$flag" in true|YES|1) ;; *) exit 1 ;; esac
    fi
done
state PARTITIONS
diskutil list -plist "/dev/$disk" >"$work/layout"
top=AllDisksAndPartitions.0
[ "$(get "$work/layout" "$top.DeviceIdentifier")" = "$disk" ] || exit 1
[ "$(get "$work/layout" "$top.Partitions.0.DeviceIdentifier")" = "$disk"s1 ] || exit 1
if get "$work/layout" "$top.Partitions.1.DeviceIdentifier" >/dev/null 2>&1; then exit 1; fi
for child in "/dev/$disk"s*; do
    [ "$child" = "/dev/$disk"s1 ] || exit 1
done
state GUARDED
