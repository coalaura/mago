package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	loginTimestampSize = 8
	loginFrameSize     = 1 + loginTimestampSize + 64
)

type consoleProbe func(context.Context, string) (string, error)

type keyboardRow struct {
	first          byte
	plain, shifted string
}

var (
	securePrompt = regexp.MustCompile(`^prompt [1-9][0-9]* [0-9A-Fa-f-]{36}$`)

	// US keyboard, make codes from PC scan code set 1. Bit 7 means Shift.
	loginRows = [...]keyboardRow{
		{2, "1234567890-=", "!@#$%^&*()_+"},
		{16, "qwertyuiop", "QWERTYUIOP"},
		{30, "asdfghjkl", "ASDFGHJKL"},
		{44, "zxcvbnm", "ZXCVBNM"},
	}
)

func (vm *machine) signIn(ctx context.Context, client *ssh.Client, input io.Writer, work string) {
	command := "/bin/sh -c " + quote(string(asset("guest/console.sh"))) + " mago " + quote(vm.spec.User) + " "

	probe := func(ctx context.Context, mode string) (string, error) {
		if manualLogin(work) {
			return "manual", nil
		}

		var output strings.Builder

		err := remote(ctx, client, command+mode, nil, &output, io.Discard)

		return strings.TrimSpace(output.String()), err
	}

	err := vm.loginOnce(ctx, input, probe, 200*time.Millisecond)

	if ctx.Err() != nil {
		return
	}

	if err != nil {
		log.Warnln("Automatic login " + err.Error() + ". Sign in manually if needed")

		return
	}

	log.Successln("Desktop signed in as " + vm.spec.User)
}

// Require the same secure prompt twice. After one submission we only
// observe the console owner, even if the password was rejected.
func (vm *machine) loginOnce(parent context.Context, input io.Writer, probe consoleProbe, interval time.Duration) error {
	started := time.Now()
	ctx, cancel := context.WithTimeout(parent, 20*time.Second)
	defer cancel()

	// Release the native window on every exit, even if the console is
	// already signed in or SSH fails. The window also has its own timeout.
	defer func() {
		written, err := input.Write([]byte{'R'})
		if err != nil || written != 1 {
			debug("Could not release desktop input through the login pipe")
		}
	}()

	written, err := input.Write([]byte{'C'})
	if err != nil || written != 1 {
		return errors.New("could not start the desktop check")
	}

	var firstPrompt string

	mode := "check"

	for {
		sampled := time.Now()

		state, err := probe(ctx, mode)
		if err != nil || ctx.Err() != nil {
			return errors.New("could not verify the console")
		}

		switch {
		case state == "signed-in":
			return nil
		case state == "wait" && firstPrompt == "":
		case mode != "check" || !securePrompt.MatchString(state):
			return errors.New("skipped")
		case firstPrompt == "":
			firstPrompt = state
		case firstPrompt != state:
			return errors.New("skipped because the login screen changed")
		default:
			err = vm.submitLogin(ctx, input, sampled)
			if err != nil {
				return err
			}

			debug("Auto-login submitted %s after starting console checks", time.Since(started).Round(time.Millisecond))
			mode = "confirm"
			firstPrompt = ""
		}

		select {
		case <-ctx.Done():
			return errors.New("could not be confirmed")
		case <-time.After(interval):
		}
	}
}

func (vm *machine) submitLogin(ctx context.Context, input io.Writer, sampled time.Time) error {
	password, err := vm.adminPassword()
	if err != nil {
		return errors.New("needs a usable saved password or --password-stdin")
	}

	frame, err := loginFrame(password, sampled)
	if err != nil {
		return err
	}

	defer clear(frame[:])

	if ctx.Err() != nil || time.Since(sampled) > time.Second {
		return errors.New("skipped because the prompt check expired")
	}

	written, err := input.Write(frame[:])
	if err != nil || written != len(frame) {
		return errors.New("could not send the login request")
	}

	return nil
}

func manualLogin(work string) bool {
	report := tailFile(filepath.Join(work, "openvmm.log"), 64<<10)

	return bytes.Contains(report, []byte("MAGO-LOGIN ")) || bytes.Contains(report, []byte("OVM-DIRECT closed."))
}

// The private pipe takes C (check), at most one P (password) frame, then R (release).
func loginFrame(password string, sampled time.Time) ([loginFrameSize]byte, error) {
	var frame [loginFrameSize]byte

	if !passwordPattern.MatchString(password) {
		return frame, errors.New("unsupported password for desktop login")
	}

	frame[0] = 'P'
	binary.LittleEndian.PutUint64(frame[1:], uint64(sampled.UnixMilli()))

	codes := frame[1+loginTimestampSize:]

	for index := range len(password) {
		code := loginScanCode(password[index])
		if code == 0 {
			return [loginFrameSize]byte{}, errors.New("unmapped desktop login key")
		}

		codes[index] = code
	}

	return frame, nil
}

func loginScanCode(key byte) byte {
	for _, row := range loginRows {
		column := strings.IndexByte(row.plain, key)
		if column >= 0 {
			return row.first + byte(column)
		}

		column = strings.IndexByte(row.shifted, key)
		if column >= 0 {
			return (row.first + byte(column)) | 0x80
		}
	}

	return 0
}
