package arm64

import (
	"context"
	"errors"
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

		dir := os.Getenv("MAGO_ARM64_CAPTURE")

		err := os.WriteFile(filepath.Join(dir, "ready"), nil, 0600)
		if err != nil {
			os.Exit(3)
		}

		var control [1]byte

		_, err = io.ReadFull(os.Stdin, control[:])
		if !errors.Is(err, io.EOF) {
			os.Exit(4)
		}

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
	done := make(chan error, 1)

	go func() {
		done <- runColdBoot(ctx, cmd, Options{Network: true, CaptureDir: dir})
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

	err := <-done
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation: %v", err)
	}

	files, _ := filepath.Glob(filepath.Join(dir, "boot-*", "flushed"))
	if len(files) != 1 {
		t.Fatal("child did not finish on EOF")
	}
}
