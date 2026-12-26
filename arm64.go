package main

import (
	"context"
	"fmt"
	"net/http"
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

	var (
		message string
		session *restoreSession
		diskDir string
	)

	args := make([]string, 0, 7)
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

		var (
			media   *restoreMedia
			signing *http.Client
		)

		if opts.install {
			media, err = loadRestoreMedia(ctx, opts.restore)
			if err != nil {
				return fmt.Errorf("restore manifest: %w", err)
			}

			signing, err = newSigningClient()
			if err != nil {
				return fmt.Errorf("creating Apple signing client: %w", err)
			}

			defer signing.CloseIdleConnections()

			err = checkSigningTLS(ctx, signing)
			if err != nil {
				return fmt.Errorf("connecting to Apple signing service: %w", err)
			}
		}

		machine, err := openARMDisks(opts.install)
		if err != nil {
			return err
		}

		defer machine.Close()

		session, err = newRestoreSession(machine.dir, media, signing)
		if err != nil {
			return err
		}

		if !quiet {
			log.Subf("Private restore disks in %s (64 GiB sparse system, 32 MiB AUX)\n", machine.dir)
		}

		mode := "restore"
		message = "Starting macOS restore on OpenVMM (direct kernel entry, 1 CPU, 4 GiB, no installation)"

		if opts.install {
			if !quiet {
				log.Subln("Reading this VM's personalization nonces from Apple firmware")
			}

			session.nonces, err = readFirmwareNonces(ctx, self, machine.dir)
			if err != nil {
				return fmt.Errorf("VMApple DFU: %w", err)
			}

			mode = "install"
			diskDir = machine.dir
			message = "Starting macOS 27 restore on OpenVMM (experimental, 1 CPU, 4 GiB)"
		}

		if opts.mode == "watch" {
			args = append(args, "--watch")
		}

		args = append(args, mode, dir, machine.dir)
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

	if opts.kernel == "" && !opts.install {
		limit := 2 * time.Minute

		if opts.restore != "" {
			limit = 21 * time.Minute
		}

		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}

	if !quiet {
		log.Stepln(message)
	}

	var stopMonitor func()

	child := ctx

	if session != nil && opts.install {
		child, stopMonitor = session.monitorInstall(ctx)
	}

	cmd := arm64Command(child, self, args...)

	if opts.kernel != "" {
		cmd.Stdin = os.Stdin
	}

	prepareChild(cmd)

	if session != nil {
		session.ctx = child

		err = runRestoreChild(cmd, session)

		if stopMonitor != nil {
			cause := context.Cause(child)
			stopMonitor()

			if cause != nil {
				return fmt.Errorf("install at checkpoint %.100q: %w", session.lastCheckpoint, cause)
			}
		}

		if err == nil && opts.install {
			err = bootRestoredMachine(ctx, self, diskDir)
		}
	} else {
		cmd.Stdout = os.Stdout

		err = cmd.Run()
	}

	if err == nil {
		return nil
	}

	contextErr := ctx.Err()
	if contextErr != nil {
		return contextErr
	}

	return fmt.Errorf("ARM64 engine: %w", err)
}

func arm64Command(ctx context.Context, self string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, self, args...)
	cmd.Env = append(os.Environ(), "MAGO_VMM_PROCESS=1")
	cmd.Stderr = os.Stderr

	return cmd
}

func runRestoreChild(cmd *exec.Cmd, session *restoreSession) error {
	hash, err := session.bootManifestHash()
	if err != nil {
		return fmt.Errorf("personalizing restore boot: %w", err)
	}

	input, err := cmd.StdinPipe()
	if err != nil {
		return err
	}

	output, err := cmd.StdoutPipe()
	if err != nil {
		input.Close()

		return err
	}

	err = cmd.Start()
	if err != nil {
		return err
	}

	// Install boots consume the SHA-384 digest before the first USB transfer.
	if hash != nil {
		_, err = input.Write(hash)
		if err != nil {
			input.Close()
			output.Close()
			_ = cmd.Wait()

			return fmt.Errorf("sending boot manifest hash: %w", err)
		}
	}

	protocolErr := serveRestore(output, input, session)
	if protocolErr != nil {
		// Stop at the next bulk IN and let the guest engine flush both images.
		_, _ = input.Write([]byte{endSession})
	}

	input.Close()
	output.Close()

	childErr := cmd.Wait()

	err = session.restoreResult(protocolErr, childErr)
	if err != nil {
		return err
	}

	if !quiet {
		if session.media == nil {
			log.Stepln("macOS restore services verified | APFS ramdisk, launchd, VirtIO storage, restored_external QueryType")
			log.Subln("Stopped before installation. Private restore disks retained.")
		} else {
			log.Stepln("Restore completed and both disks were flushed")
		}
	}

	return nil
}

// Enter the ROM in a new OpenVMM process, retaining the machine lock
// across both stages. No restore media is passed to the second process.
func bootRestoredMachine(ctx context.Context, self, dir string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()

	rom, err := cachedFirmware(ctx)
	if err != nil {
		return err
	}

	if !quiet {
		log.Stepln("Attempting a cold boot from the restored disks (serial console)")
	}

	args := []string{"--single-process", "--ovm-arm64"}

	if verbose {
		args = append(args, "--verbose")
	}

	cmd := arm64Command(ctx, self, append(args, "cold-boot", rom, dir)...)
	cmd.Stdout = os.Stdout

	prepareChild(cmd)

	err = cmd.Run()

	contextErr := ctx.Err()
	if contextErr != nil {
		err = contextErr
	}

	if err != nil {
		return fmt.Errorf("firmware boot of %s: %w", dir, err)
	}

	if !quiet {
		log.Stepln("Disk boot reached macOS 27 launchd and powered off")
	}

	return nil
}
