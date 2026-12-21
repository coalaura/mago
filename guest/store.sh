# Identify volumes via the single APFS physical store in our private target GPT.
state STORE
find_partition "@STORE@"
store=$(get "$work/part" DeviceIdentifier)
disk=$(get "$work/part" ParentWholeDisk)
printf '%s\n' "$disk" | grep -Eq '^disk[0-9]+$' || exit 1
[ "$found" = "/dev/$store" ] || exit 1
diskutil info -plist "/dev/$disk" >"$work/disk"
test "$(get "$work/disk" TotalSize)" = "@BYTES@"
state CONTAINER
diskutil apfs list -plist >"$work/containers"
i=0
container=
while get "$work/containers" "Containers.$i.ContainerReference" >/dev/null 2>&1; do
    if [ "$(get "$work/containers" "Containers.$i.PhysicalStores.0.DeviceIdentifier")" = "$store" ]; then
        test -z "$container"
        if get "$work/containers" "Containers.$i.PhysicalStores.1.DeviceIdentifier" >/dev/null 2>&1; then
            echo "mago requires one physical store"
            exit 1
        fi
        container="Containers.$i.Volumes"
    fi
    i=$((i+1))
done
test -n "$container"
