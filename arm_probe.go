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

// Run the translator in the same isolated engine process used for a normal boot.
func probeARM64(ctx context.Context, iterations int) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	if !quiet {
		log.Stepln(fmt.Sprintf("Testing ARM64 translation on OpenVMM (iterations per workload %d)", iterations))
	}

	args := []string{"--single-process", "--ovm-arm64-probe", strconv.Itoa(iterations)}

	if verbose {
		args = append(args, "--verbose")
	}

	cmd := exec.CommandContext(ctx, self, args...)
	cmd.Env = append(os.Environ(), "MAGO_VMM_PROCESS=1")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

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
