package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/coalaura/mago/internal/host"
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

type consoleWatchCase struct {
	mode, result, stages string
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

	if frame[0] != 'P' || binary.LittleEndian.Uint64(frame[1:]) != uint64(now.UnixMilli()) {
		t.Fatal("invalid login header")
	}

	want := [64]byte{2, 130, 11, 139, 140, 141, 16, 144, 30, 158, 44, 172}
	if !bytes.Equal(frame[9:], want[:]) {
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
		{name: "escape before entry", states: []string{loginPrompt, "manual"}},
		{name: "escape after entry", states: []string{loginPrompt, loginPrompt, "manual"}, submit: true},
		{name: "lost SSH after entry", states: []string{loginPrompt, loginPrompt}, submit: true},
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
				if !bytes.HasPrefix(pipe.Bytes(), []byte("C")) || (pipe.Len() > 1) != (mode == "confirm") {
					t.Fatal("wrong probe mode")
				}

				if len(states) == 0 {
					return "", errors.New("connection closed")
				}

				state := states[0]
				states = states[1:]

				return state, nil
			}

			wantBytes := 2 // C, R

			if test.submit {
				wantBytes += 73 // P, timestamp, 64 scan codes
			}

			err := vm.loginOnce(t.Context(), &pipe, probe, 0)
			if (err == nil) != test.success || pipe.Len() != wantBytes {
				t.Fatalf("wrote %d bytes, want %d, error %v", pipe.Len(), wantBytes, err)
			}

			data := pipe.Bytes()
			if data[wantBytes-1] != 'R' || (test.submit && data[1] != 'P') || bytes.Contains(data, []byte(vm.password)) {
				t.Fatal("invalid login exchange")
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

	if err == nil || pipe.String() != "CR" {
		t.Fatal("cancellation must release input without submitting")
	}

	pipe.Reset()

	err = vm.submitLogin(t.Context(), &pipe, time.Now().Add(-2*time.Second))
	if err == nil || pipe.Len() != 0 {
		t.Fatal("stale prompt accepted")
	}
}

func TestManualLogin(t *testing.T) {
	work := t.TempDir()
	path := filepath.Join(work, "openvmm.log")

	cases := map[string]bool{
		"OVM-DIRECT ready mode=native":     false,
		"OVM-DIRECT closed.":               true,
		"MAGO-LOGIN cancelled with Escape": true,
		"MAGO-LOGIN timed out":             true,
	}

	for line, manual := range cases {
		err := os.WriteFile(path, []byte(line), 0600)
		if err != nil {
			t.Fatal(err)
		}

		if manualLogin(work) != manual {
			t.Fatalf("unexpected login decision for %q", line)
		}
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

func TestLoginBannerWait(t *testing.T) {
	now := time.Now()
	session := monitor{began: now, vm: &machine{}}

	if session.loginBannerWait(now) != 0 {
		t.Fatal("normal startup should have no extra read deadline")
	}

	session.vm.autoLogin = true

	if session.loginBannerWait(now) != 600*time.Millisecond {
		t.Fatal("expected quick probes during early sign-in")
	}

	if session.loginBannerWait(now.Add(30*time.Second)) != 0 {
		t.Fatal("quick probes should end after 30 seconds")
	}

	session.stopping = now
	if session.loginBannerWait(now) != 0 {
		t.Fatal("shutdown must allow the full handshake timeout")
	}
}

// A forwarded TCP port can be open before sshd is ready to speak.
func TestSilentLoginPort(t *testing.T) {
	vm := newMachine(options{dir: t.TempDir(), action: "start", autoLogin: true})
	vm.spec = testConfig()

	err := host.SecureDir(filepath.Dir(vm.key))
	if err != nil {
		t.Fatal(err)
	}

	err = vm.createCredentials()
	if err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	defer listener.Close()

	vm.live.Port = listener.Addr().(*net.TCPAddr).Port

	started := time.Now()
	_, err = vm.dialSSH(t.Context(), false, 100*time.Millisecond)

	if !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(started) >= 3*time.Second {
		t.Fatalf("silent SSH forward did not time out promptly: %v", err)
	}
}

// A slow key exchange must retain the full budget once sshd responds.
func TestLoginHandshakeDeadline(t *testing.T) {
	reader, writer := net.Pipe()
	defer reader.Close()
	defer writer.Close()

	// An expired handshake deadline makes its restoration observable
	// without sleeping or depending on scheduler timing.
	conn := bannerConn{Conn: reader, handshakeDeadline: time.Now().Add(-time.Second)}

	err := reader.SetReadDeadline(time.Now().Add(3 * time.Second))
	if err != nil {
		t.Fatal(err)
	}

	go writer.Write([]byte("SSH-2"))

	var banner [4]byte

	_, err = io.ReadFull(&conn, banner[:])
	if err != nil || string(banner[:]) != "SSH-" {
		t.Fatalf("reading SSH banner: %q, %v", banner, err)
	}

	_, err = conn.Read(banner[:])
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected restored handshake deadline: %v", err)
	}
}

func TestConsoleWatch(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX sh")
	}

	tests := []consoleWatchCase{
		{"watch", loginPrompt, "ADLKWS"},
		{"check", "wait", "ADLKW"},
		{"confirm", "wait", ""},
	}

	// The first local read sees no prompt. Only watch may sample again.
	script := strings.Replace(consoleFixtures, "ioreg() {", `ioreg() {
    if [ "$remaining" = 10 ] || [ "$remaining" = 1 ]; then return 0; fi`, 1)

	script += string(asset("guest/console.sh"))

	for _, test := range tests {
		cmd := exec.Command("/bin/sh", "-c", script, "mago", "mago", test.mode, "timing")

		var trace bytes.Buffer

		cmd.Stderr = &trace

		out, err := cmd.Output()
		if err != nil || strings.TrimSpace(string(out)) != test.result || trace.String() != test.stages {
			t.Fatalf("%s: %q, stages %q, %v", test.mode, out, trace.String(), err)
		}
	}
}
