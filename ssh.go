package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/term"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/ui"
)

// OpenVMM accepts loopback connections before the guest starts sshd. Early
// probes use a short read deadline until the first byte of the SSH banner.
type bannerConn struct {
	net.Conn
	handshakeDeadline time.Time
}

var invalidAlias = regexp.MustCompile(`[^a-zA-Z0-9_-]+`)

func (conn *bannerConn) Read(buffer []byte) (int, error) {
	count, err := conn.Conn.Read(buffer)
	if count <= 0 || conn.handshakeDeadline.IsZero() {
		return count, err
	}

	resetErr := conn.SetReadDeadline(conn.handshakeDeadline)
	if resetErr != nil {
		return count, resetErr
	}

	conn.handshakeDeadline = time.Time{}

	return count, err
}

func (vm *machine) alias() string {
	return "mago-" + invalidAlias.ReplaceAllString(filepath.Base(vm.dir), "-")
}

func (vm *machine) hostID() string {
	return "mago-" + strings.ToLower(vm.spec.ID)
}

func (vm *machine) sshConfig() error {
	content := fmt.Sprintf(`Host %s
    HostName 127.0.0.1
    Port %d
    User %s
    IdentityFile "%s"
    UserKnownHostsFile "%s"
    HostKeyAlias %s
    IdentitiesOnly yes
    StrictHostKeyChecking yes
`, vm.alias(), vm.live.Port, vm.spec.User, filepath.ToSlash(vm.key), filepath.ToSlash(vm.trust), vm.hostID())

	return host.WriteFile(filepath.Join(vm.dir, "ssh_config"), []byte(content))
}

func (vm *machine) connect(ctx context.Context, enroll bool) (*ssh.Client, error) {
	return vm.dialSSH(ctx, enroll, 0)
}

func (vm *machine) dialSSH(ctx context.Context, enroll bool, bannerWait time.Duration) (*ssh.Client, error) {
	signer, err := keySigner(vm.key)
	if err != nil {
		return nil, err
	}

	alias := vm.hostID()

	var key ssh.PublicKey

	check := func(_ string, address net.Addr, presented ssh.PublicKey) error {
		if !host.Exists(vm.trust) && enroll {
			key = presented

			return nil
		}

		verify, err := knownhosts.New(vm.trust)
		if err != nil {
			return err
		}

		return verify(net.JoinHostPort(alias, "22"), address, presented)
	}

	settings := &ssh.ClientConfig{User: vm.spec.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: check, HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}}
	address := fmt.Sprintf("127.0.0.1:%d", vm.live.Port)
	dialer := net.Dialer{Timeout: 2 * time.Second}

	socket, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(4 * time.Second)
	limit, ok := ctx.Deadline()

	if ok && limit.Before(deadline) {
		deadline = limit
	}

	err = socket.SetDeadline(deadline)
	if err != nil {
		socket.Close()

		return nil, err
	}

	bannerDeadline := time.Now().Add(bannerWait)
	if bannerWait > 0 && bannerDeadline.Before(deadline) {
		err = socket.SetReadDeadline(bannerDeadline)
		if err != nil {
			socket.Close()

			return nil, err
		}

		socket = &bannerConn{Conn: socket, handshakeDeadline: deadline}
	}

	conn, channels, requests, err := ssh.NewClientConn(socket, address, settings)
	if err != nil {
		socket.Close()

		return nil, err
	}

	client := ssh.NewClient(conn, channels, requests)

	var reply bytes.Buffer

	err = remote(ctx, client, "cat /Library/Mago/identity && id -un", nil, &reply, io.Discard)
	if err != nil || strings.TrimSpace(reply.String()) != vm.spec.ID+"\n"+vm.spec.User {
		client.Close()

		return nil, fmt.Errorf("guest identity or user verification failed (%v)", err)
	}

	if key != nil {
		err = host.WriteFile(vm.trust, []byte(knownhosts.Line([]string{alias}, key)+"\n"))
		if err != nil {
			client.Close()

			return nil, err
		}
	}

	socket.SetDeadline(time.Time{})

	return client, nil
}

func (vm *machine) interactiveSSH(ctx context.Context) error {
	configPath := filepath.Join(vm.dir, "ssh_config")

	executable, err := exec.LookPath("ssh")
	if err == nil {
		args := []string{"-F", configPath, vm.alias()}
		args = append(args, vm.args...)

		process := exec.CommandContext(ctx, executable, args...)
		process.Stdin = os.Stdin
		process.Stdout = os.Stdout
		process.Stderr = os.Stderr

		err = process.Run()

		failure, ok := errors.AsType[*exec.ExitError](err)
		if ok {
			return exitCode(failure.ExitCode())
		}

		return err
	}

	client, err := vm.connect(ctx, false)
	if err != nil {
		return err
	}

	defer client.Close()

	if len(vm.args) > 0 {
		return remote(ctx, client, strings.Join(vm.args, " "), os.Stdin, os.Stdout, os.Stderr)
	}

	session, err := client.NewSession()
	if err != nil {
		return err
	}

	defer session.Close()

	session.Stdin = os.Stdin
	session.Stdout = os.Stdout
	session.Stderr = os.Stderr

	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		width, height, err := term.GetSize(fd)
		if err != nil {
			return err
		}

		err = session.RequestPty("xterm-256color", height, width, ssh.TerminalModes{})
		if err != nil {
			return err
		}

		saved, err := term.MakeRaw(fd)
		if err != nil {
			return err
		}

		defer term.Restore(fd, saved)
	}

	err = session.Shell()
	if err != nil {
		return err
	}

	return commandResult(session.Wait())
}

func (vm *machine) verifyGuest(ctx context.Context, client *ssh.Client, phase string) error {
	command := `test -f /var/db/.AppleSetupDone && test -w "$HOME" &&
 { test -s "$HOME/Library/Application Support/com.apple.wallpaper/Store/Index.plist" || test -s /Library/Mago/solid.png; } &&
 test "$(id -u)" = 501 && id -Gn | tr " " "\n" | grep -qx admin &&
 sudo -n -l /sbin/shutdown -h now >/dev/null &&
 sw_vers -productVersion && sw_vers -buildVersion && uname -r && sysctl -n hw.physicalcpu && sysctl -n hw.logicalcpu &&
 sysctl -n hw.memsize && defaults read com.apple.universalaccess reduceTransparency`

	if phase == "verify" {
		command += ` && umask 077 && echo ` + vm.spec.ID + ` > "$HOME/.mago-boot-proof" && sync`
	} else {
		command += ` && test "$(cat "$HOME/.mago-boot-proof")" = ` + vm.spec.ID
	}

	var output bytes.Buffer

	err := remote(ctx, client, command, nil, &output, ui.Progress)
	if err != nil {
		return fmt.Errorf("guest setup check: %w", err)
	}

	return vm.verifyConfiguration(output.String())
}

func (vm *machine) verifyConfiguration(output string) error {
	fields := strings.Fields(output)
	if len(fields) != 7 || fields[3] != strconv.Itoa(vm.spec.CPUs) || fields[4] != fields[3] || fields[6] != "1" {
		return fmt.Errorf("unexpected guest configuration %q", fields)
	}

	selected := vm.state.Installer
	if fields[0] != selected.Version || fields[1] != selected.Build || fields[2] != "25.6.0" {
		return fmt.Errorf("installed macOS %s (%s), Darwin %s, expected %s (%s), Darwin 25.6.0", fields[0], fields[1], fields[2], selected.Version, selected.Build)
	}

	memory, err := strconv.ParseInt(fields[5], 10, 64)
	delta := memory - int64(vm.spec.Memory)*gib

	if err != nil || delta <= -512<<20 || delta >= 512<<20 {
		return errors.New("guest memory verification failed")
	}

	return nil
}

func (vm *machine) ensureTools(ctx context.Context, client *ssh.Client, install bool) error {
	ui.Log.Subln("Checking Clang and the macOS SDK")

	command := "/bin/bash -c " + quote(string(asset("guest/clt-check.sh")))

	var result bytes.Buffer

	err := remote(ctx, client, command, nil, &result, ui.Progress)
	if err != nil {
		return fmt.Errorf("toolchain check: %w", err)
	}

	if strings.TrimSpace(result.String()) == "mago-clt-unavailable" && install {
		password, err := vm.adminPassword()
		if err != nil {
			return err
		}

		ui.Log.Subln("Installing Xcode Command Line Tools")

		setup := "sudo -k -S -p '' -- /bin/bash -c " + quote(string(asset("guest/clt-install.sh")))

		path := filepath.Join(vm.work, "clt.log")

		output, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}

		defer output.Close()

		var stream io.Writer = output

		if ui.Verbose && !ui.Quiet {
			stream = io.MultiWriter(output, ui.Progress)
		}

		err = remote(ctx, client, setup, strings.NewReader(password+"\n"), stream, stream)
		if err != nil {
			return fmt.Errorf("CLT installation failed (%v), see %s", err, path)
		}

		return vm.ensureTools(ctx, client, false)
	}

	lines := strings.Split(strings.TrimSpace(result.String()), "\n")
	if len(lines) != 5 || lines[4] != "mago-clt-ok" {
		return errors.New("compiler or SDK is missing")
	}

	ui.Log.Subln(lines[3] + " - compile, link and execution passed")

	return nil
}

func newKey() (*pem.Block, error) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	return ssh.MarshalPrivateKey(private, "mago")
}

func publicKey(signer ssh.Signer) []byte {
	return ssh.MarshalAuthorizedKey(signer.PublicKey())
}

func quote(text string) string {
	return "'" + strings.ReplaceAll(text, "'", "'\"'\"'") + "'"
}

func commandResult(err error) error {
	var status *ssh.ExitError

	if errors.As(err, &status) && status.ExitStatus() > 0 {
		return exitCode(status.ExitStatus())
	}

	return err
}

func remote(ctx context.Context, client *ssh.Client, command string, input io.Reader, output, stderr io.Writer) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}

	stop := context.AfterFunc(ctx, func() {
		client.Close()
	})

	defer stop()

	session, err := client.NewSession()
	if err != nil {
		return err
	}

	defer session.Close()

	session.Stdin = input
	session.Stdout = output
	session.Stderr = stderr

	err = session.Run(command)

	if ctx.Err() != nil {
		return ctx.Err()
	}

	return commandResult(err)
}
