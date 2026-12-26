package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"syscall"
	"time"
)

// Use the same isolated engine process as a normal boot.
func runARM64(ctx context.Context, opts options) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	var message string

	args := make([]string, 0, 6)
	args = append(args, "--single-process", "--ovm-arm64")

	if verbose {
		args = append(args, "--verbose")
	}

	switch {
	case opts.iterations > 0:
		iterations := strconv.Itoa(opts.iterations)
		message = "Benchmarking ARM64 on OpenVMM (" + iterations + " iterations)"
		args = append(args, "bench", iterations)
	case opts.restore != "":
		if !quiet {
			log.Stepln("Preparing macOS 27.3.1 (" + ipswBuild + ") restore media")
		}

		dir, err := prepareRestore(ctx, opts.restore)
		if err != nil {
			return err
		}

		machine, err := openRestoreMachine()
		if err != nil {
			return err
		}

		defer machine.Close()

		if !quiet {
			log.Subf("Private restore disks in %s (64 GiB sparse system, 32 MiB AUX)\n", machine.dir)
		}

		message = "Starting macOS restore on OpenVMM (direct kernel entry, 1 CPU, 4 GiB, no installation)"
		args = append(args, "restore", dir, machine.dir)
	case opts.firmware != "":
		path, err := prepareFirmware(ctx, opts.firmware)
		if err != nil {
			return err
		}

		message = "Probing VMApple firmware on OpenVMM (1 CPU, 4 GiB, read-only disks)"
		args = append(args, "firmware", path, firmwareDir())
	case opts.kernel != "":
		message = "Booting ARM64 Linux on OpenVMM (1 CPU, 512 MiB)"
		args = append(args, "linux", opts.kernel)

		if opts.initrd != "" {
			args = append(args, opts.initrd)
		}
	default:
		message = "Checking the ARM64 system on OpenVMM"
		args = append(args, "check")
	}

	if opts.kernel == "" {
		limit := 2 * time.Minute

		if opts.restore != "" {
			// Give the engine time to report its own twenty-minute boot timeout.
			limit = 21 * time.Minute
		}

		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}

	if !quiet {
		log.Stepln(message)
	}

	cmd := exec.CommandContext(ctx, self, args...)
	cmd.Env = append(os.Environ(), "MAGO_VMM_PROCESS=1")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	if opts.kernel != "" {
		cmd.Stdin = os.Stdin
	}

	prepareChild(cmd)

	err = cmd.Run()
	if err == nil {
		return nil
	}

	contextErr := ctx.Err()
	if contextErr != nil {
		return contextErr
	}

	return fmt.Errorf("ARM64 engine: %w", err)
}
