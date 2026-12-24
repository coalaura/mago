#!/usr/bin/env bash
# Run only under a private Xvfb display. The demo uses a synthetic framebuffer.
set -Eeuo pipefail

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
trap 'echo "Display test failed at line $LINENO: $BASH_COMMAND" >&2' ERR

wait_for_title() {
    timeout "$1" xdotool search --sync --onlyvisible --limit 1 --name "$2"
}

open_window() {
    local title=$1
    shift
    MAGO_VMM_PROCESS=1 "$exe" --single-process --ovm-display-test "$@" >"$log" 2>&1 &
    pid=$!
    window=$(wait_for_title 10 "$title")
    xdotool windowfocus --sync "$window"
    xdotool mousemove --window "$window" 250 250
    sleep 0.2
}

check_control() {
    xdotool key space
    wait_for_title 5 '1152x864' >/dev/null
    xdotool key Escape
    wait "$pid"
    pid=
}

# Positive control. A normal window must receive the synthetic keystrokes.
open_window 'Space changes mode'
check_control

# Escape cancels login. Keep input held through the grace period so the
# window must regain control without forwarding the held Space to the guest.
open_window '1024x768 .*Booting .*View only' --gfx --ovm-window --ovm-login
xdotool key space F10
xdotool click 1
xdotool click 4
xdotool keydown space
xdotool mousedown 1
xdotool key Escape
wait_for_title 4 '1024x768 .*F10 show host cursor' >/dev/null
grep -Fq 'MAGO-LOGIN cancelled with Escape' "$log"
xdotool keyup space
xdotool mouseup 1
test "$(grep -c 'OVM-DIRECT test mode' "$log")" = 1
check_control
test "$(grep -c 'OVM-DIRECT test mode' "$log")" = 2

open_window 'View only' --gfx --ovm-window --ovm-watch
xdotool key space F10 Escape
xdotool click 1
xdotool click 4
xdotool windowsize --sync "$window" 800 720
sleep 0.5
kill -0 "$pid"
xdotool getwindowname "$window" | grep -F '1024x768 | View only'
test "$(grep -c 'OVM-DIRECT test mode' "$log")" = 1
