package arm64

import (
	"context"
	"errors"
	"fmt"
	"io"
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
	RepairOnly                             bool
	NVRAMFrom, RestoreLog                  string
	BootTimeout                            time.Duration
	Network, TryMacOS                      bool
	CaptureDir                             string
	Iterations                             int
	Version                                string
}

// Console write errors must not stop forwarding output to runtime.log.
type bootConsole struct{}

func (bootConsole) Write(data []byte) (int, error) {
	_, _ = os.Stderr.Write(data)

	return len(data), nil
}

// Run starts the ARM64 engine in the same isolated process as a normal boot.
func Run(ctx context.Context, opts Options) error {
	otherBootMode := opts.TryMacOS || opts.InspectISC || opts.RepairBoot || opts.NVRAMFrom != ""
	liveOptions := opts.Watch || opts.Firmware != "" || opts.Network || opts.CaptureDir != ""
	restoreRequested := opts.Install || opts.Restore != ""

	if opts.Watch && opts.InspectISC {
		return errors.New("cannot watch read-only inspection")
	}

	if opts.RepairOnly && (opts.Boot == "" || otherBootMode || liveOptions || restoreRequested) {
		return errors.New("boot preparation requires an existing installation without live boot or restore options")
	}

	if opts.TryMacOS && (opts.Boot == "" || opts.InspectISC || opts.RepairBoot || opts.NVRAMFrom != "") {
		return errors.New("normal startup trial requires an existing installation without repair or migration")
	}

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

			group := volumeGroup(info.volume)

			inventory, inventoryErr := inspectBootGroup(machine.dir, group, os.Stdout)
			if inventoryErr != nil {
				inventory.payloads = nil
			}

			var logErr error

			if opts.RestoreLog != "" {
				logErr = inspectRestoreLog(opts.RestoreLog, machine.dir, group, inventory.payloads, os.Stdout)
			}

			return errors.Join(previewErr, inventoryErr, logErr)
		}

		if opts.RepairOnly {
			return repairOnly(ctx, self, machine.dir, opts.Version)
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

	var restoreCapture string

	if opts.Install && opts.CaptureDir != "" {
		err := os.MkdirAll(opts.CaptureDir, 0700)
		if err != nil {
			return err
		}

		path, err := os.MkdirTemp(opts.CaptureDir, "restore-")
		if err != nil {
			return err
		}

		restoreCapture = path

		fmt.Fprintf(os.Stderr, "VMApple | restore framebuffer capture directory %s\n", path)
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

		if opts.Install {
			cmd.Env = append(cmd.Environ(), "MAGO_ARM64_RESTORE_CAPTURE="+restoreCapture)
			session.purple = &purpleProxy{ctx: child, dial: dialPurple}
			session.trace = &provisioningTrace{warnings: os.Stderr}
			cmd.Stderr = io.MultiWriter(bootConsole{}, session.trace)
		}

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

var errBootLimit = errors.New("configured disk boot time limit reached")

// Enter the ROM in a new OpenVMM process, retaining the machine lock
// across both stages. No restore media is passed to the second process.
func bootRestoredMachine(ctx context.Context, self, dir string, opts Options, fresh *restoreSession) error {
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
		info, err := prepareNVRAM(dir, opts.NVRAMFrom, false)
		if err != nil {
			return fmt.Errorf("preparing NVRAM: %w", err)
		}

		if fresh != nil {
			// The restore checkpoint can succeed even when policy generation was skipped.
			inventoryErr := inspectISC(dir, volumeGroup(info.volume), os.Stderr)
			if inventoryErr != nil {
				fmt.Fprintf(os.Stderr, "VMApple | post-restore inventory incomplete: %v\n", inventoryErr)
			}
		}
	}

	if ui.Verbose {
		inspectBoot(dir, rom)

		if !opts.TryMacOS {
			defer reportBootVariables(dir, "after")
		}
	}

	if !ui.Quiet {
		ui.Log.Subf("Cold boot of %s using %s\n", filepath.Base(dir), filepath.Base(rom))

		if opts.Firmware == "" && !opts.TryMacOS {
			ui.Log.Subf("To retry without restoring, run %s -v arm64 --boot %s\n", filepath.Base(self), filepath.Base(dir))
		}

		ui.Log.Stepln("Attempting a cold boot from the restored disks (serial console)")
	}

	args := []string{"--single-process", "--ovm-arm64"}

	if ui.Verbose {
		args = append(args, "--verbose")
	}

	mode := "cold-boot"

	if opts.TryMacOS {
		mode = "trial-boot"
	}

	timeout := opts.BootTimeout

	if timeout > 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeoutCause(ctx, timeout, errBootLimit)
		defer cancel()
	}

	cmd := arm64Command(ctx, self, append(args, mode, rom, dir)...)
	cmd.Stdout = os.Stdout

	host.PrepareChild(cmd)

	ranges, err := bootRanges(dir)
	if err != nil {
		ui.Debug("VMApple | boot partition map unavailable: %v", err)
	}

	cmd.Env = append(cmd.Environ(), "MAGO_ARM64_BOOT_RANGES="+ranges)

	err = runColdBoot(ctx, cmd, dir, opts)
	if err != nil {
		if ctx.Err() != nil {
			return err
		}

		return fmt.Errorf("firmware boot of %s: %w", dir, err)
	}

	if !ui.Quiet {
		ui.Log.Stepln("VMApple disk boot finished")
	}

	return nil
}

// A dedicated parent-to-child pipe keeps stdin free of terminal data.
// On Ctrl+C or deadline the VP first pulses the virtual power key. It then
// has 20s for guest poweroff plus an additional 25s for final capture and I/O.
func runColdBoot(ctx context.Context, cmd *exec.Cmd, dir string, opts Options) error {
	err := ctx.Err()
	if err != nil {
		return err
	}

	var (
		capture    string
		report     io.Writer = os.Stderr
		trialBanks []byte
	)

	if opts.CaptureDir != "" {
		err = os.MkdirAll(opts.CaptureDir, 0700)
		if err != nil {
			return err
		}

		capture, err = os.MkdirTemp(opts.CaptureDir, "boot-")
		if err != nil {
			return err
		}

		log, err := os.OpenFile(filepath.Join(capture, "runtime.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}

		defer log.Close()
		defer log.Sync()

		report = io.MultiWriter(log, bootConsole{})
		// Use the same writer so os/exec serializes both streams. A closed
		// PowerShell pipeline must not cut off the child's final diagnostics.
		cmd.Stderr = report
		cmd.Stdout = report
		fmt.Fprintf(report, "VMApple | framebuffer capture directory %s\n", capture)
	}

	if opts.TryMacOS {
		trialBanks, err = prepareStartupTrial(dir, report)
		if err != nil {
			return err
		}
	}

	fmt.Fprintf(report, "VMApple | boot trial=%t network=%t timeout=%s\n", opts.TryMacOS, opts.Network, opts.BootTimeout)
	cmd.Env = append(cmd.Environ(), "MAGO_ARM64_CONTROL=1", "MAGO_ARM64_WATCH="+strconv.FormatBool(opts.Watch), "MAGO_ARM64_NAT="+strconv.FormatBool(opts.Network), "MAGO_ARM64_CAPTURE="+capture)

	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}

	defer reader.Close()
	defer writer.Close()

	cmd.Stdin = reader
	cmd.WaitDelay = 45 * time.Second

	cmd.Cancel = func() error {
		fmt.Fprintf(report, "VMApple | %v, requesting guest shutdown (up to 20s grace)\n", context.Cause(ctx))

		return writer.Close()
	}

	err = cmd.Start()
	if err != nil {
		return err
	}

	reader.Close()

	// The initial trial seed is private to the pipe. Subsequent EOF still
	// means shutdown. Start Wait concurrently with the send for WaitDelay.
	var sent chan error

	if opts.TryMacOS {
		sent = make(chan error, 1)

		go func() {
			_, err := writer.Write(trialBanks)
			sent <- err
		}()
	}

	err = cmd.Wait()
	fmt.Fprintf(report, "VMApple | supervisor child_exit=%d context=%v result=%v\n", cmd.ProcessState.ExitCode(), ctx.Err(), err)

	if sent != nil {
		sendErr := <-sent
		if sendErr != nil && (ctx.Err() == nil || context.Cause(ctx) == errBootLimit) {
			return errors.Join(err, fmt.Errorf("sending startup trial: %w", sendErr))
		}
	}

	// exec.CommandContext can return DeadlineExceeded even when the child
	// handled EOF, finalized storage and exited successfully. Only our own
	// timer can complete the session this way. Preserve parent cancellation.
	if bootLimitCompleted(ctx, cmd.ProcessState.Success(), err) {
		fmt.Fprintln(report, "VMApple | boot limit reached, engine completed storage cleanup. Check the shutdown summary for guest poweroff.")

		return nil
	}

	if err == nil {
		return ctx.Err()
	}

	contextErr := ctx.Err()
	if contextErr != nil && !errors.Is(err, contextErr) {
		return fmt.Errorf("shutdown failed or timed out, check disk flush messages: %w", err)
	}

	return err
}

func prepareStartupTrial(dir string, report io.Writer) ([]byte, error) {
	aux, err := readAux(dir, "aux.img")
	if err != nil {
		return nil, err
	}

	trialBanks, err := startupTrial(bankPair(aux))
	if err != nil {
		return nil, fmt.Errorf("normal startup trial: %w", err)
	}

	var group string

	for index := range chrpBankCount {
		bank := trialBanks[index*chrpSize : (index+1)*chrpSize]
		if index == 1 && bank[0] == 0 {
			// startupTrial already verified this entire bank is blank.
			fmt.Fprintln(report, "VMApple | trial bank=1 empty (unchanged)")

			continue
		}

		info, err := parseCHRP(bank)
		if err != nil {
			return nil, err
		}

		group = volumeGroup(info.volume)
		fmt.Fprintf(report, "VMApple | trial bank=%d %s recovery_command=false\n", index, info)
	}

	// Log the baseline with the trial results even if capture is disabled.
	err = inspectISC(dir, group, report)
	if err != nil {
		fmt.Fprintf(report, "VMApple | preflight inventory incomplete: %v\n", err)
	}

	return trialBanks, nil
}

func bootLimitCompleted(ctx context.Context, success bool, err error) bool {
	return success && context.Cause(ctx) == errBootLimit && (err == nil || err == context.DeadlineExceeded)
}
