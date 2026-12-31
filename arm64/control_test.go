package arm64

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Use a real child and an inherited stdin pipe, including on Windows.
func TestColdBootControl(t *testing.T) {
	if os.Getenv("MAGO_TEST_CONTROL_CHILD") == "yes" {
		if os.Getenv("MAGO_ARM64_CONTROL") != "1" || os.Getenv("MAGO_ARM64_NAT") != "true" {
			os.Exit(2)
		}

		if os.Getenv("MAGO_ARM64_POWER_HOLD_MS") != "1200" || os.Getenv("MAGO_ARM64_TCP_MODE") != "software" || os.Getenv("MAGO_ARM64_SHUTDOWN_GRACE_MS") != "45000" {
			os.Exit(8)
		}

		dir := os.Getenv("MAGO_ARM64_CAPTURE")

		seed := make([]byte, chrpBankCount*chrpSize)

		_, err := io.ReadFull(os.Stdin, seed)
		if err != nil {
			os.Exit(6)
		}

		_, err = parseCHRP(seed[:chrpSize])
		if err != nil {
			os.Exit(7)
		}

		err = os.WriteFile(filepath.Join(dir, "ready"), nil, 0600)
		if err != nil {
			os.Exit(3)
		}

		var control [1]byte

		_, err = io.ReadFull(os.Stdin, control[:])
		if !errors.Is(err, io.EOF) {
			os.Exit(4)
		}

		os.Stderr.WriteString("shutdown diagnostics after EOF\n")

		err = os.WriteFile(filepath.Join(dir, "flushed"), nil, 0600)
		if err != nil {
			os.Exit(5)
		}

		os.Exit(0)
	}

	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestColdBootControl$")
	cmd.Env = append(os.Environ(), "MAGO_TEST_CONTROL_CHILD=yes")

	bank, _, err := convertNVV3(testStore(t, false))
	if err != nil {
		t.Fatal(err)
	}

	aux := make([]byte, restoreDisks[0].size)
	banks := bankPair(aux)
	copy(banks, bank)
	copy(banks[chrpSize:], bank)

	err = os.WriteFile(filepath.Join(dir, "aux.img"), aux, 0600)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)

	go func() {
		done <- runColdBoot(ctx, cmd, dir, Options{Network: true, TCPMode: "software", ShutdownGrace: 45 * time.Second, PowerHold: 1200 * time.Millisecond, CaptureDir: dir, TryMacOS: true})
	}()

	for {
		ready, _ := filepath.Glob(filepath.Join(dir, "boot-*", "ready"))
		if len(ready) > 0 {
			break
		}

		select {
		case err := <-done:
			t.Fatalf("exited before control request: %v", err)
		case <-time.After(10 * time.Millisecond):
		}
	}

	cancel()

	err = <-done

	if cmd.WaitDelay != 70*time.Second {
		t.Fatalf("bad supervisor wait %s", cmd.WaitDelay)
	}

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation: %v", err)
	}

	files, _ := filepath.Glob(filepath.Join(dir, "boot-*", "flushed"))
	if len(files) != 1 {
		t.Fatal("child did not finish on EOF")
	}

	log, err := os.ReadFile(filepath.Join(filepath.Dir(files[0]), "runtime.log"))
	if err != nil || !bytes.Contains(log, []byte("shutdown diagnostics after EOF")) || !bytes.Contains(log, []byte("supervisor child_exit=0")) {
		t.Fatal(string(log), err)
	}
}

func TestBootLimitCompletion(t *testing.T) {
	ctx, cancel := context.WithTimeoutCause(t.Context(), 0, errBootLimit)
	defer cancel()

	if !bootLimitCompleted(ctx, true, context.DeadlineExceeded) || !bootLimitCompleted(ctx, true, nil) ||
		bootLimitCompleted(ctx, false, context.DeadlineExceeded) || bootLimitCompleted(ctx, true, io.ErrClosedPipe) {
		t.Fatal("incorrect child exit handling")
	}

	wrapped, cancelWrapped := context.WithCancelCause(t.Context())
	cancelWrapped(fmt.Errorf("boot: %w", errBootLimit))

	if !bootLimitCompleted(wrapped, true, fmt.Errorf("wait: %w", context.DeadlineExceeded)) {
		t.Fatal("wrapped boot limit or deadline not recognized")
	}

	parent, stop := context.WithTimeout(t.Context(), 0)
	defer stop()

	if bootLimitCompleted(parent, true, context.DeadlineExceeded) {
		t.Fatal("swallowed parent timeout")
	}
}

func TestRecoveryProbeSeed(t *testing.T) {
	if os.Getenv("MAGO_TEST_PROBE_CHILD") == "yes" {
		seed := make([]byte, chrpBankCount*chrpSize)

		_, err := io.ReadFull(os.Stdin, seed)
		if err != nil || os.Getenv("MAGO_ARM64_TCP_MODE") != "wire" {
			os.Exit(3)
		}

		err = os.WriteFile(filepath.Join(os.Getenv("MAGO_ARM64_CAPTURE"), "seed"), seed, 0600)
		if err != nil {
			os.Exit(4)
		}

		if os.Getenv("MAGO_ARM64_PVG") == "true" {
			err := os.WriteFile(reimsFile, []byte("OFF present_capture FAIL mid=7 reason=no_resident_content frame_mapping=0 t=18\n"), 0600)
			if err != nil {
				os.Exit(5)
			}
		}

		fmt.Fprintln(os.Stderr, "VMApple | boot attempt=1 trial=true")
		os.Exit(0)
	}

	dir := t.TempDir()
	aux := make([]byte, restoreDisks[0].size)

	for i := range bankPair(aux) {
		bankPair(aux)[i] = byte(i + 1)
	}

	err := os.WriteFile(filepath.Join(dir, "aux.img"), aux, 0600)
	if err != nil {
		t.Fatal(err)
	}

	err = os.WriteFile(filepath.Join(dir, "ecid"), []byte("1234567890ABCDEF\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestRecoveryProbeSeed$")
	cmd.Env = append(os.Environ(), "MAGO_TEST_PROBE_CHILD=yes")

	err = runColdBoot(ctx, cmd, dir, Options{Network: true, TCPMode: "wire", CaptureDir: dir, ProbeRecovery: true, PVG: true})
	if err != nil {
		t.Fatal(err)
	}

	paths, _ := filepath.Glob(filepath.Join(dir, "boot-*", "seed"))
	if len(paths) != 1 {
		t.Fatal(paths)
	}

	seed, err := os.ReadFile(paths[0])
	if err != nil || !bytes.Equal(seed, bankPair(aux)) {
		t.Fatal("probe changed startup banks", err)
	}

	report, err := os.ReadFile(filepath.Join(filepath.Dir(paths[0]), "provisioning.txt"))
	if err != nil || !bytes.Contains(report, []byte("disposable=true recovery_probe=true")) {
		t.Fatal(err, string(report))
	}

	names := []string{"runtime.log", "provisioning.txt"}

	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(filepath.Dir(paths[0]), name))
		if err != nil || !bytes.Contains(data, []byte("Reims event=capture_no_resident_content count=1")) || bytes.Contains(data, []byte("mid=7")) {
			t.Fatal(name, err, string(data))
		}
	}
}
