package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	loginPrompt = "prompt 120 11111111-2222-4333-8444-555555555555"

	// The ioreg fields and process paths are from the initial Tahoe login screen.
	consoleFixtures = `
stat() { echo "root 0"; }
id() { if [ "${2-}" = "_securityagent" ]; then echo 92; else echo 501; fi; }
dscl() { echo "mago 501"; }
defaults() {
    case "$3" in
      AppleCurrentKeyboardLayoutInputSourceID) [ "$2" = com.apple.HIToolbox ] || return 1; echo com.apple.keylayout.US ;;
      *) return 1 ;;
    esac
}
ps() {
    echo '  191 88 /System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer
  192 0 /System/Library/CoreServices/loginwindow.app/Contents/MacOS/loginwindow
  358 92 /System/Library/Frameworks/Security.framework/Versions/A/MachServices/SecurityAgent.bundle/Contents/MacOS/SecurityAgent'
}
ioreg() {
    echo '      "IOConsoleUsers" = ({"kCGSSessionOnConsoleKey"=Yes,"CGSSessionUniqueSessionUUID"="11111111-2222-4333-8444-555555555555","kSCSecuritySessionID"=100001,"kCGSessionLongUserNameKey"="Unknown User","kCGSSessionSecureInputPID"=120,"kCGSessionLoginDoneKey"=No,"kCGSSessionUserIDKey"=88,"kCGSSessionAuditIDKey"=100001,"kCGSSessionIDKey"=257,"kCGSSessionGroupIDKey"=88,"kCGSSessionUserNameKey"="unknown"})'
}
`
)

type loginCLICase struct {
	args          string
	enabled, fail bool
}

type loginCase struct {
	name            string
	states          []string
	submit, success bool
}

type consoleCase struct {
	old, replacement, want string
}

func TestAutoLoginCLI(t *testing.T) {
	cases := []loginCLICase{
		{args: "start tahoe"},
		{args: "start tahoe --auto-login", enabled: true},
		{args: "start tahoe --temporary --auto-login --password-stdin", enabled: true},
		{args: "start tahoe --auto-login --mount src=. --password-stdin", enabled: true},
		{args: "start tahoe --password-stdin", fail: true},
		{args: "start tahoe --auto-login --vnc", fail: true},
		{args: "start tahoe --headless --auto-login", fail: true},
		{args: "run tahoe --auto-login -- true", fail: true},
		{args: "create tahoe --auto-login --accept-license", fail: true},
	}

	for _, test := range cases {
		var got options

		err := cliRun(strings.Fields("mago "+test.args), func(_ context.Context, opts options) error {
			got = opts

			return nil
		})

		if (err != nil) != test.fail || got.autoLogin != test.enabled {
			t.Errorf("%s: auto-login=%v, error=%v", test.args, got.autoLogin, err)
		}
	}
}

func TestLoginFrame(t *testing.T) {
	now := time.Now()

	frame, err := loginFrame("1!0)_+qQaAzZ", now)
	if err != nil {
		t.Fatal(err)
	}

	if binary.LittleEndian.Uint64(frame[:]) != uint64(now.UnixMilli()) {
		t.Fatal("invalid login timestamp")
	}

	want := [64]byte{2, 130, 11, 139, 140, 141, 16, 144, 30, 158, 44, 172}
	if !bytes.Equal(frame[8:], want[:]) {
		t.Fatal("invalid scan codes or padding")
	}

	valid := []string{alphabet, "!@#$%^&*()_+=-", strings.Repeat("X", 64)}

	for _, password := range valid {
		_, err := loginFrame(password, now)
		if err != nil {
			t.Fatal(err)
		}
	}

	invalid := []string{"", "ABCDEFGHIJK", "ABCDEFGHIJK\n", strings.Repeat("X", 65)}

	for _, password := range invalid {
		_, err := loginFrame(password, now)
		if err == nil {
			t.Fatal("invalid password accepted")
		}
	}
}

func TestLoginOnce(t *testing.T) {
	changedPrompt := strings.Replace(loginPrompt, "120", "121", 1)

	cases := []loginCase{
		{name: "normal", states: []string{"wait", loginPrompt, loginPrompt, "wait", "signed-in"}, submit: true, success: true},
		{name: "signed in", states: []string{"signed-in"}, success: true},
		{name: "user input", states: []string{loginPrompt, "manual"}},
		{name: "different secure PID", states: []string{loginPrompt, changedPrompt}},
		{name: "lost secure input", states: []string{loginPrompt, "wait", loginPrompt, loginPrompt}},
		{name: "invalid output", states: []string{"prompt 120"}},
		{name: "SSH failure", states: []string{loginPrompt}},
		{name: "no replay", states: []string{loginPrompt, loginPrompt, loginPrompt, loginPrompt}, submit: true},
	}

	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			var pipe bytes.Buffer

			vm := &machine{password: "Example12345"}
			states := test.states

			probe := func(_ context.Context, mode string) (string, error) {
				if (pipe.Len() != 0) != (mode == "confirm") {
					t.Fatal("wrong probe mode")
				}

				if len(states) == 0 {
					return "", errors.New("connection closed")
				}

				state := states[0]
				states = states[1:]

				return state, nil
			}

			want := 0

			if test.submit {
				want = 72
			}

			err := vm.loginOnce(t.Context(), &pipe, probe, 0)
			if (err == nil) != test.success || pipe.Len() != want {
				t.Fatalf("wrote %d bytes, error %v", pipe.Len(), err)
			}
		})
	}
}

func TestLoginCancellation(t *testing.T) {
	var pipe bytes.Buffer

	vm := &machine{password: "Example12345"}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	calls := 0

	err := vm.loginOnce(ctx, &pipe, func(context.Context, string) (string, error) {
		calls++

		if calls == 2 {
			cancel()
		}

		return loginPrompt, nil
	}, 0)

	if err == nil || pipe.Len() != 0 {
		t.Fatal("submitted after cancellation")
	}

	err = vm.submitLogin(t.Context(), &pipe, time.Now().Add(-2*time.Second))
	if err == nil || pipe.Len() != 0 {
		t.Fatal("stale prompt accepted")
	}
}

func TestTahoeConsoleProbe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX sh")
	}

	cases := []consoleCase{
		{"", "", loginPrompt},
		{"root 0", "mago 501", "signed-in"},
		{"root 0", "other 502", "manual"},
		{"191 88", "120 88", loginPrompt},
		{"191 88", "120 501 /Applications/UnrelatedApp\n 191 88", "wait"},
		{"mago 501", "mago 501\nother 502", "manual"},
		{"keylayout.US", "keylayout.French", "manual"},
		{"*) return 1", "SHOWFULLNAME) echo 1", "manual"},
		{`LoginDoneKey"=No`, `LoginDoneKey"=Yes`, "wait"},
		{`SecureInputPID"=120`, `SecureInputPID"=0`, "wait"},
		{"/WindowServer", "/UnrelatedApp", "wait"},
		{"/MacOS/SecurityAgent", "/MacOS/NotAgent", "wait"},
		{"/MacOS/loginwindow", "/MacOS/NotLoginWindow", "wait"},
		{`unknown"})`, `unknown"},{})`, "wait"},
	}

	probe := string(asset("guest/console.sh"))

	for _, test := range cases {
		script := strings.Replace(consoleFixtures, test.old, test.replacement, 1) + probe

		out, err := exec.Command("/bin/sh", "-c", script, "mago", "mago", "check").CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != test.want {
			t.Errorf("%s: got %q, %v, want %s", test.old, out, err, test.want)
		}
	}
}
