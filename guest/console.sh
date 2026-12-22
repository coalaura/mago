#!/bin/sh
# Read-only probe, run as the SSH user. Never send a password to this script.
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C

owner=$(stat -f '%Su %u' /dev/console)
account="$1 501"

if [ "$owner" = "$account" ]; then
    echo signed-in
    exit 0
fi

if [ "$2" = confirm ]; then
    echo wait
    exit 0
fi

# Mago provisions one local account and a US keyboard. A user picker,
# name-and-password form or another layout needs manual interaction.
manual() {
    echo manual
    exit 0
}

[ "$owner" = "root 0" ] || manual
[ "$(id -u)" = 501 ] || manual

users=$(dscl . -list /Users UniqueID)
[ "$(printf '%s\n' "$users" | awk '$2 >= 500 { print $1, $2 }')" = "$account" ] || manual

for key in SHOWFULLNAME GuestEnabled; do
    case "$(defaults read /Library/Preferences/com.apple.loginwindow "$key" 2>/dev/null || true)" in
        ''|0|false|NO) ;;
        *) manual ;;
    esac
done

layout_key=AppleCurrentKeyboardLayoutInputSourceID
layout=$(
    defaults read /Library/Preferences/com.apple.HIToolbox "$layout_key" 2>/dev/null ||
    defaults read com.apple.HIToolbox "$layout_key" 2>/dev/null ||
    plutil -extract "$layout_key" raw -o - "$HOME/Library/Preferences/com.apple.HIToolbox.plist" 2>/dev/null || true
)

case "$layout" in
    com.apple.keylayout.US|com.apple.keylayout.ABC) ;;
    *) manual ;;
esac

# A secure input PID alone can also represent an application or a lock
# screen. Accept only the single, pre-login console session seen on Tahoe.
security_uid=$(id -u _securityagent)
processes=$(ps -axww -o pid=,uid=,comm=)
sessions=$(ioreg -l -w0 -d1 | awk '/"IOConsoleUsers" = /')
token=$(printf '%s\n' "$sessions" | awk -F '"' '
    /"IOConsoleUsers" = \(\{[^{}]+\}\)$/ &&
    /"kCGSSessionOnConsoleKey"=Yes[,}]/ &&
    /"kCGSessionLoginDoneKey"=No[,}]/ &&
    /"kCGSSessionUserIDKey"=88[,}]/ &&
    /"kCGSSessionUserNameKey"="unknown"[,}]/ {
        for (field = 1; field < NF; field++) {
            if ($field == "CGSSessionUniqueSessionUUID") uuid = $(field + 2)
            if ($field == "kCGSSessionSecureInputPID") pid = substr($(field + 1), 2) + 0
        }

        if (pid > 0 && length(uuid) == 36) print pid, uuid
    }')

# Tahoe can retain a secure input PID that has already exited. Require
# the whole login stack and reject a live PID belonging to another app.
if [ -n "$token" ] && printf '%s\n' "$processes" | awk -v secure="${token%% *}" -v agent_uid="$security_uid" '
    $2 == 0 && $3 == "/System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow" { login = $1; next }
    $2 == agent_uid && $3 == "/System/Library/Frameworks/Security.framework/Versions/A/MachServices/SecurityAgent.bundle/Contents/MacOS/SecurityAgent" { agent = $1; next }
    $3 ~ /^\/System\/Library\/PrivateFrameworks\/SkyLight\.framework\/(Versions\/A\/)?Resources\/WindowServer$/ { server = $1; next }
    $1 == secure { other = 1 }
    END { exit !(login && agent && server && !other) }'; then
    echo "prompt $token"
else
    echo wait
fi
