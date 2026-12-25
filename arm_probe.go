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

	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	log.Stepln(fmt.Sprintf("Testing ARM64 translation on OpenVMM (%d iterations)", iterations))

	cmd := exec.CommandContext(ctx, self, "--single-process", "--ovm-arm64-probe", strconv.Itoa(iterations))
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
