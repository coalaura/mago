# The package is a read-only mapping of the host cache. The writable app
# belongs on a separate, disposable disk, never on the installation target.
state PACKAGE
test -s "$v/APP.TAR"
find_partition "@PACKAGE@"
package=/Volumes/MAGOPKG
if [ ! -f "$package/PKG00.BIN" ]; then diskutil mount readOnly "$found"; fi
diskutil info -plist "$package" >"$work/package"
test "/dev/$(get "$work/package" DeviceIdentifier)" = "$found"
test "$(get "$work/package" MountPoint)" = "$package"
test -s "$package/PKG00.BIN"

state STAGING
find_partition "@STAGE@"
scratch=$(get "$work/part" ParentWholeDisk)
printf '%s\n' "$scratch" | grep -Eq '^disk[0-9]+$' || exit 1
test "$found" = "/dev/${scratch}s1"
test "$(get "$work/part" DeviceIdentifier)" = "${scratch}s1"
# Check the GPT entry itself. The unformatted partition has no filesystem size.
diskutil list -plist "/dev/$scratch" >"$work/layout"
part=AllDisksAndPartitions.0.Partitions.0
test "$(get "$work/layout" "$part.DeviceIdentifier")" = "${scratch}s1"
test "$(get "$work/layout" "$part.Size")" = "@STAGEBYTES@"
test "$(get "$work/layout" "$part.Content")" = Apple_HFS
stage=/Volumes/MAGOSTAGE
test ! -e "$stage"
state STAGEFORMAT
diskutil eraseVolume HFS+ MAGOSTAGE "$found"
state STAGEMOUNT
diskutil info -plist "$stage" >"$work/stage"
test "/dev/$(get "$work/stage" DeviceIdentifier)" = "$found"
test "$(get "$work/stage" MountPoint)" = "$stage"

state EXTRACTING
tar -xpf "$v/APP.TAR" -C "$stage" || {
    echo "mago: tar failed while extracting APP.TAR (exit $?)"
    exit 1
}
app="$stage/Install macOS Tahoe.app"
soi="$app/Contents/Resources/startosinstall"
state APPPATH
test -s "$app/Contents/Info.plist" && test -f "$soi" && test -s "$soi" || {
    echo "mago: incomplete installer bundle at $app"
    exit 1
}
state APPMODE
test -x "$soi" || { ls -l "$soi"; echo "mago: startosinstall cannot execute"; exit 1; }
state SUPPORT
mkdir -p "$app/Contents/SharedSupport"
ss="$app/Contents/SharedSupport/SharedSupport.dmg"
test ! -e "$ss"
test ! -L "$ss"
state COPYING
cat "$package"/PKG[0-9][0-9].BIN >"$ss"
state SIZE
size=$(stat -f %z "$ss")
test "$size" = "@PKGSIZE@" || { echo "mago: SharedSupport.dmg $size bytes, expected @PKGSIZE@"; exit 1; }
if command -v shasum >/dev/null; then
    state CHECKSUM
    actual=$(shasum -a 256 "$ss" | cut -d' ' -f1)
    test "$actual" = "@PKGHASH@" || { echo "mago: SharedSupport.dmg checksum mismatch"; exit 1; }
fi
