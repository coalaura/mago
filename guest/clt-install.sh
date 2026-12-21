#!/bin/bash
# Called with sudo on the installed system. Never install a general macOS update.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
unset DEVELOPER_DIR SDKROOT
exec </dev/null
umask 022
tools=/Library/Developer/CommandLineTools
marker=/private/tmp/.com.apple.dt.CommandLineTools.installondemand.in-progress

# Leave any selected full Xcode installation alone, even if it is broken.
current=$(/usr/bin/xcode-select -p 2>/dev/null || true)
if [[ -n "$current" && "$current" != "$tools" ]]; then
    echo "An existing developer directory is selected: $current. Check it with xcode-select -p." >&2
    exit 1
fi

if [[ ! -x "$tools/usr/bin/clang" ]]; then
    # Homebrew uses this on-demand hint to make softwareupdate list the CLT.
    # Never follow a link, truncate a pre-existing marker or remove someone else's file.
    if [[ -L "$marker" ]] || [[ -e "$marker" && ! -f "$marker" ]]; then
        echo 'Unexpected type for the Command Line Tools request marker.' >&2
        exit 1
    fi
    if [[ ! -e "$marker" ]]; then
        (set -C; : >"$marker")
        trap 'rm -f "$marker"' EXIT
        trap 'exit 1' HUP INT TERM
    fi

    # Accept only stable, numeric CLT labels. Use the complete Apple label as one argument.
    label=
    for attempt in 1 2 3; do
        echo "Looking for Apple's Command Line Tools (attempt $attempt/3)..."
        if catalog=$(/usr/sbin/softwareupdate --list); then
            label=$(printf '%s\n' "$catalog" |
                sed -n -E 's/^[[:space:]]*\*[[:space:]]*Label:[[:space:]]*(Command Line Tools for Xcode[ -][0-9]+(\.[0-9]+)*(-[0-9]+(\.[0-9]+)*)?)[[:space:]]*$/\1/p' |
                sed -E 's/^Command Line Tools for Xcode[ -]([0-9.]+)(-.*)?$/\1 &/' |
                sort -V | tail -n 1 | cut -d ' ' -f 2-)
            if [[ -n "$label" ]]; then break; fi
        fi
        if [[ "$attempt" != 3 ]]; then sleep 10; fi
    done
    if [[ -z "$label" ]]; then
        echo 'No stable CLT label found. Check Apple Software Update connectivity or install an Apple CLT package manually.' >&2
        exit 1
    fi
    echo "Installing $label"
    /usr/sbin/softwareupdate --install "$label"
fi

if [[ ! -x "$tools/usr/bin/clang" ]]; then
    echo 'Software Update finished without installing the Command Line Tools compiler.' >&2
    exit 1
fi
if [[ -z "$current" ]]; then
    /usr/bin/xcode-select --switch "$tools"
fi
