# Never unpack over another attempt or write through its symlinks.
state STAGING
stage="$vol/.mago-@NONCE@"
mkdir -m 755 "$stage"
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
cat "$v"/PKG[0-9][0-9].BIN >"$ss"
state SIZE
size=$(stat -f %z "$ss")
test "$size" = "@PKGSIZE@" || { echo "mago: SharedSupport.dmg $size bytes, expected @PKGSIZE@"; exit 1; }
if command -v shasum >/dev/null; then
    state CHECKSUM
    actual=$(shasum -a 256 "$ss" | cut -d' ' -f1)
    test "$actual" = "@PKGHASH@" || { echo "mago: SharedSupport.dmg checksum mismatch"; exit 1; }
fi
state INSTALLER
trap - EXIT
"$soi" --volume "$vol" --agreetolicense --nointeraction --rebootdelay 10 || {
    echo "mago: startosinstall returned $?"
    state FAILEDINSTALLER
    shutdown -h now
    exit 1
}
