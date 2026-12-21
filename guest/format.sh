test -s "$v/APP.TAR"
test -s "$v/PKG00.BIN"
test ! -e "/Volumes/Macintosh HD"
state FORMATTING
diskutil eraseDisk APFS "Macintosh HD" GPT "/dev/$disk"
vol="/Volumes/Macintosh HD"
test -d "$vol"
diskutil info -plist "$vol" >"$work/formatted"
volume_id=$(get "$work/formatted" VolumeUUID | tr '[:lower:]' '[:upper:]')
printf 'MAGO1 @NONCE@ VOLUMEID %s\n' "$volume_id"
state FORMATTED
