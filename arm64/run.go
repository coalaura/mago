package arm64

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/ui"
)

type Options struct {
	Firmware, Restore, Boot                string
	Kernel, Initrd                         string
	Install, Watch, RepairBoot, InspectISC bool
	NVRAMFrom                              string
	BootTimeout                            time.Duration
	Network                                bool
	CaptureDir                             string
	Iterations                             int
	Version                                string
}

// Run starts the ARM64 engine in the same isolated process as a normal boot.
func Run(ctx context.Context, opts Options) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	if opts.Boot != "" {
		machine, err := openInstalledMachine(opts.Boot)
		if err != nil {
			return err
		}

		defer machine.Close()

		if opts.InspectISC {
			info, previewErr := prepareNVRAM(machine.dir, opts.NVRAMFrom, true)
			if previewErr != nil {
				fmt.Printf("NVRAM preview failed: %v\n", previewErr)
			}

			return errors.Join(previewErr, inspectISC(machine.dir, volumeGroup(info.volume), os.Stdout))
		}

		return bootRestoredMachine(ctx, self, machine.dir, opts, nil)
	}

	var (
		message string
		session *restoreSession
		diskDir string
	)

	args := make([]string, 0, 7)
	args = append(args, "--single-process", "--ovm-arm64")

	if ui.Verbose {
		args = append(args, "--verbose")
	}

	switch {
	case opts.Iterations > 0:
		iterations := strconv.Itoa(opts.Iterations)
		message = "Benchmarking ARM64 on OpenVMM (" + iterations + " iterations)"
		args = append(args, "bench", iterations)
	case opts.Restore != "":
		if !ui.Quiet {
			ui.Log.Stepln("Preparing macOS 27.3.1 (" + IPSWBuild + ") restore media")
		}

		dir, err := prepareRestore(ctx, opts.Restore)
		if err != nil {
			return err
		}

		var (
			media   *restoreMedia
			signing *http.Client
		)

		if opts.Install {
			media, err = loadRestoreMedia(ctx, opts.Restore)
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

		machine, err := openARMDisks(opts.Install)
		if err != nil {
			return err
		}

		defer machine.Close()

		session, err = newRestoreSession(machine.dir, media, signing, opts.Version)
		if err != nil {
			return err
		}

		if !ui.Quiet {
			ui.Log.Subf("Private restore disks in %s (64 GiB sparse system, 32 MiB AUX)\n", machine.dir)
		}

		mode := "restore"
		message = "Starting macOS restore on OpenVMM (direct kernel entry, 1 CPU, 4 GiB, no installation)"

		if opts.Install {
			if !ui.Quiet {
				ui.Log.Subln("Reading this VM's personalization nonces from Apple firmware")
			}

			session.nonces, err = readFirmwareNonces(ctx, self, machine.dir)
			if err != nil {
				return fmt.Errorf("VMApple DFU: %w", err)
			}

			session.newBootNonce()
			mode = "install"
			diskDir = machine.dir
			message = "Starting macOS 27 restore on OpenVMM (experimental, 1 CPU, 4 GiB)"
		}

		if opts.Watch {
			args = append(args, "--watch")
		}

		args = append(args, mode, dir, machine.dir)
	case opts.Firmware != "":
		path, err := prepareFirmware(ctx, opts.Firmware)
		if err != nil {
			return err
		}

		message = "Probing VMApple firmware on OpenVMM (1 CPU, 4 GiB, read-only disks)"
		args = append(args, "firmware", path, firmwareDir())
	case opts.Kernel != "":
		message = "Booting ARM64 Linux on OpenVMM (1 CPU, 512 MiB)"
		args = append(args, "linux", opts.Kernel)

		if opts.Initrd != "" {
			args = append(args, opts.Initrd)
		}
	default:
		message = "Checking the ARM64 system on OpenVMM"
		args = append(args, "check")
	}

	if opts.Kernel == "" && !opts.Install {
		limit := 2 * time.Minute

		if opts.Restore != "" {
			limit = 21 * time.Minute
		}

		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, limit)
		defer cancel()
	}

	if !ui.Quiet {
		ui.Log.Stepln(message)
	}

	var stopMonitor func()

	child := ctx

	if session != nil && opts.Install {
		child, stopMonitor = session.monitorInstall(ctx)
	}

	cmd := arm64Command(child, self, args...)

	if opts.Kernel != "" {
		cmd.Stdin = os.Stdin
	}

	host.PrepareChild(cmd)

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

		if err == nil && opts.Install {
			err = bootRestoredMachine(ctx, self, diskDir, opts, session)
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
	identity, err := session.bootIdentity()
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

	// Install boots consume the boot identity before the first USB transfer.
	if identity != nil {
		_, err = input.Write(identity)
		if err != nil {
			input.Close()
			output.Close()
			_ = cmd.Wait()

			return fmt.Errorf("sending boot identity: %w", err)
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

	if !ui.Quiet {
		if session.media == nil {
			ui.Log.Stepln("macOS restore services verified | APFS ramdisk, launchd, VirtIO storage, restored_external QueryType")
			ui.Log.Subln("Stopped before installation. Private restore disks retained.")
		} else {
			ui.Log.Stepln("Restore completed and both disks were flushed")
		}
	}

	return nil
}

// Enter the ROM in a new OpenVMM process, retaining the machine lock
// across both stages. No restore media is passed to the second process.
func bootRestoredMachine(ctx context.Context, self, dir string, opts Options, fresh *restoreSession) error {
	timeout := opts.BootTimeout

	if fresh != nil {
		timeout = 30 * time.Minute
	}

	if timeout > 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	rom, err := diskFirmware(ctx, dir, opts.Firmware)
	if err != nil {
		return err
	}

	if opts.NVRAMFrom != "" {
		_, err = verifyBootROM(rom)
		if err != nil {
			return err
		}
	}

	if opts.RepairBoot || fresh != nil {
		err = prepareBootSlot(ctx, self, dir, rom, opts.Version, fresh)
		if err != nil {
			return fmt.Errorf("preparing boot slot for %s: %w", filepath.Base(dir), err)
		}
	}

	if opts.NVRAMFrom != "" || fresh != nil || opts.RepairBoot {
		_, err = prepareNVRAM(dir, opts.NVRAMFrom, false)
		if err != nil {
			return fmt.Errorf("preparing NVRAM: %w", err)
		}
	}

	if ui.Verbose {
		inspectBoot(dir, rom)
		defer reportBootVariables(dir, "after")
	}

	if !ui.Quiet {
		ui.Log.Subf("Cold boot of %s using %s\n", filepath.Base(dir), filepath.Base(rom))

		if opts.Firmware == "" {
			ui.Log.Subf("To retry without restoring, run %s -v arm64 --boot %s\n", filepath.Base(self), filepath.Base(dir))
		}

		ui.Log.Stepln("Attempting a cold boot from the restored disks (serial console)")
	}

	args := []string{"--single-process", "--ovm-arm64"}

	if ui.Verbose {
		args = append(args, "--verbose")
	}

	cmd := arm64Command(ctx, self, append(args, "cold-boot", rom, dir)...)
	cmd.Stdout = os.Stdout

	host.PrepareChild(cmd)

	err = runColdBoot(ctx, cmd, opts)
	if err != nil {
		if ctx.Err() != nil {
			return err
		}

		return fmt.Errorf("firmware boot of %s: %w", dir, err)
	}

	if !ui.Quiet {
		ui.Log.Stepln("Disk boot reached macOS 27 launchd and powered off")
	}

	return nil
}

// A dedicated parent-to-child pipe keeps stdin free of terminal data.
// On Ctrl+C or deadline the VP first pulses the virtual power key. It then
// has 20s for guest poweroff plus an additional 25s for final capture and I/O.
func runColdBoot(ctx context.Context, cmd *exec.Cmd, opts Options) error {
	err := ctx.Err()
	if err != nil {
		return err
	}

	var capture string

	if opts.CaptureDir != "" {
		err = os.MkdirAll(opts.CaptureDir, 0700)
		if err != nil {
			return err
		}

		capture, err = os.MkdirTemp(opts.CaptureDir, "boot-")
		if err != nil {
			return err
		}

		fmt.Fprintf(os.Stderr, "VMApple | framebuffer capture directory %s\n", capture)
	}

	cmd.Env = append(cmd.Environ(), "MAGO_ARM64_CONTROL=1", "MAGO_ARM64_NAT="+strconv.FormatBool(opts.Network), "MAGO_ARM64_CAPTURE="+capture)

	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}

	defer reader.Close()
	defer writer.Close()

	cmd.Stdin = reader
	cmd.WaitDelay = 45 * time.Second

	cmd.Cancel = func() error {
		fmt.Fprintf(os.Stderr, "VMApple | %v, requesting guest shutdown (20s grace)\n", ctx.Err())

		return writer.Close()
	}

	err = cmd.Start()
	if err != nil {
		return err
	}

	reader.Close()

	err = cmd.Wait()
	if err == nil {
		return ctx.Err()
	}

	contextErr := ctx.Err()
	if contextErr != nil && !errors.Is(err, contextErr) {
		return fmt.Errorf("shutdown failed or timed out, check disk flush messages: %w", err)
	}

	return err
}
