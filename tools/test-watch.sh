#!/usr/bin/env bash
# Run only under a private Xvfb display. The demo uses a synthetic framebuffer.
set -euo pipefail

# Isolate keyboard and pointer events from the caller's desktop.
if [[ ${2:-} != --isolated ]]; then
    exec timeout 45 xvfb-run -a bash "$0" "$1" --isolated
fi
exe=$1
pid=
log=$(mktemp)
cleanup() {
    if [[ -n $pid ]]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    cat "$log"
    rm -f "$log"
}
trap cleanup EXIT

open_window() {
    local title=$1
    shift
    MAGO_VMM_PROCESS=1 "$exe" --single-process --ovm-display-test "$@" >"$log" 2>&1 &
    pid=$!
    window=$(timeout 10 xdotool search --sync --onlyvisible --limit 1 --name "$title")
    xdotool windowfocus --sync "$window"
    xdotool mousemove --window "$window" 250 250
    sleep 0.2
}

# Positive control. A normal window must receive the synthetic keystrokes.
open_window 'Space changes mode'
xdotool key space
timeout 5 xdotool search --sync --onlyvisible --limit 1 --name '1152x864' >/dev/null
xdotool key Escape
wait "$pid"
pid=

open_window 'View only' --gfx --ovm-window --ovm-watch
xdotool key space F10 Escape
xdotool click 1
xdotool click 4
xdotool windowsize --sync "$window" 800 720
sleep 0.5
kill -0 "$pid"
xdotool getwindowname "$window" | grep -F '1024x768 | View only'
test "$(grep -c 'OVM-DIRECT test mode' "$log")" = 1
