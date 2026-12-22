i=0
data=
system=
while dev=$(get "$work/containers" "$container.$i.DeviceIdentifier" 2>/dev/null); do
    role=$(get "$work/containers" "$container.$i.Roles.0" 2>/dev/null || true)
    i=$((i+1))
    case "$role" in System|Data) ;; *) continue ;; esac
    diskutil mount "/dev/$dev" >/dev/null
    diskutil info -plist "/dev/$dev" >"$work/volume"
    path=$(get "$work/volume" MountPoint)
    case "$path" in /Volumes/*) ;; *) exit 1 ;; esac
    if [ "$role" = System ]; then test -z "$system"; system="$path"
    else test -z "$data"; data="$path"; fi
done
test -n "$system" && test -n "$data" || exit 1
test "$system" != "$data"
state VERSION
version="$system/System/Library/CoreServices/SystemVersion.plist"
test "$(get "$version" ProductBuildVersion)" = "@BUILD@"
state VOLUMES
db="$data/private/var/db"
records="$db/dslocal/nodes/Default"
base="$data/Library/Mago"
home="$data/Users/@USER@"
test -d "$records/users"
test -f "$records/groups/admin.plist"
test -d "$data/Users"
diskutil enableOwnership "$data" || exit 1
if [ ! -e "$base/identity" ]; then
    test ! -e "$db/.AppleSetupDone"
    test ! -e "$home"
    test ! -e "$records/users/@USER@.plist"
    for record in "$records"/users/*.plist; do
        uid=$(get "$record" uid.0 2>/dev/null || true)
        test "$uid" != 501 || exit 1
    done
    mkdir -p "$base"
    printf '%s\n' @TOKEN@ >"$base/identity"
fi
test "$(cat "$base/identity")" = "@TOKEN@"
test ! -e "$db/.AppleSetupDone" || { state CONFIGURED; trap - EXIT; shutdown -h now; exit 0; }
umask 022
# Use numeric ownership, avoiding Recovery's account database.
copy_root() {
    cp "$1" "$2"
    chown 0:0 "$2"
    chmod "$3" "$2"
}
copy_root "$v/USER.BIN" "$records/users/@USER@.plist" 600
group="$records/groups/admin.plist"
cp -p "$group" "$group.mago"
for pair in users:@USER@ groupmembers:@GUID@; do
    field=$(echo "$pair" | cut -d: -f1)
    value=$(echo "$pair" | cut -d: -f2)
    if ! plutil -extract "$field" xml1 -o - "$group.mago" >/dev/null 2>&1; then
        plutil -insert "$field" -xml '<array/>' "$group.mago"
    fi
    if ! plutil -extract "$field" xml1 -o - "$group.mago" | grep -Fq "<string>$value</string>"; then
        plutil -insert "$field.0" -string "$value" "$group.mago"
    fi
done
plutil -lint "$group.mago"
mv "$group.mago" "$group"
state ACCOUNT
mkdir -p "$home/.ssh" "$home/Library/Preferences" "$home/Desktop" "$home/Downloads" "$home/Documents"
chmod 700 "$home/.ssh" "$home/Library"
cp "$v/KEY.PUB" "$home/.ssh/authorized_keys"
chmod 600 "$home/.ssh/authorized_keys"
touch "$home/.skipbuddy"
prefs="$home/Library/Preferences"
cp "$v/SETUP.PLS" "$prefs/com.apple.SetupAssistant.plist"
cp "$v/UI.PLS" "$prefs/com.apple.universalaccess.plist"
cp "$v/REGION.PLS" "$prefs/.GlobalPreferences.plist"
cp "$v/INPUT.PLS" "$prefs/com.apple.HIToolbox.plist"
cp "$v/ADLIB.PLS" "$prefs/com.apple.AdLib.plist"

# Seed the account before WallpaperAgent creates its first display and space.
store="$home/Library/Application Support/com.apple.wallpaper/Store"
mkdir -p "$store"
cp "$v/INDEX.PLS" "$store/Index.plist"
chown -R 501:20 "$home"

# Before first sign-in Tahoe reads a separate, private per-account export.
# Use the installed system's solid swatch. wallpaperexportd owns later updates.
export_dir="$db/Wallpapers/@GUID@"
mkdir -p "$export_dir"
chown 0:0 "$db/Wallpapers" "$export_dir"
chmod 700 "$db/Wallpapers" "$export_dir"
copy_root "$system/System/Library/Desktop Pictures/Solid Colors/Blue Violet.png" "$export_dir/Wallpaper.png" 600
copy_root "$v/META.PLS" "$export_dir/Metadata.plist" 600

mkdir -p "$data/Library/LaunchDaemons" "$data/Library/Preferences"
copy_root "$v/DIAG.PLS" "$data/Library/Preferences/com.apple.SubmitDiagInfo.plist" 644
copy_root "$v/SSH" "$base/ssh.sh" 755
copy_root "$v/SSHD.CFG" "$base/sshd.conf" 644
copy_root "$v/DAEMON.PLS" "$data/Library/LaunchDaemons/local.mago.ssh.plist" 644
mkdir -p "$data/private/etc/sudoers.d"
copy_root "$v/STOP" "$data/private/etc/sudoers.d/mago" 440
sync
touch "$db/.AppleSetupDone"
sync
state CONFIGURED
trap - EXIT
shutdown -h now
