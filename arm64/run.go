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
	Firmware, Restore, Boot                             string
	Kernel, Initrd                                      string
	Install, Watch, RepairBoot, InspectISC              bool
	RepairOnly                                          bool
	DiagnoseProvisioning, ProvisionSession, ResumeMacOS bool
	NVRAMFrom, RestoreLog, RuntimeLog                   string
	BootTimeout, ShutdownGrace, PowerHold               time.Duration
	TCPMode                                             string
	PVGHz                                               int
	PVG, CheckVulkan, CheckNetwork                      bool
	VerifyProvisioning                                  bool
	session                                             *sessionInventory
	bootEvidence                                        []bootExtents
	probeBefore                                         provisionState
	RestoreLocalPolicy, WallClock, Input                bool
	Network, TryMacOS, ProbeRecovery                    bool
	CaptureDir                                          string
	Iterations                                          int
	Version                                             string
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
	liveOptions := opts.PVG || opts.PowerHold != 0 || opts.TCPMode != "" || opts.ShutdownGrace != 0 || opts.WallClock || opts.Input || opts.Watch || opts.Firmware != "" || opts.Network || opts.CaptureDir != ""
	restoreRequested := opts.Install || opts.Restore != ""

	persistent := opts.ProvisionSession || opts.ResumeMacOS
	provisioningConflict := otherBootMode || restoreRequested || opts.RepairOnly || opts.Kernel != "" || opts.Initrd != "" || opts.Iterations != 0 || opts.RestoreLocalPolicy

	if opts.PVGHz != 0 && (!opts.PVG || opts.PVGHz < 5 || opts.PVGHz > 120) {
		return errors.New("invalid PVG refresh rate")
	}

	if (opts.CheckVulkan || opts.CheckNetwork) && (opts.CheckVulkan && opts.CheckNetwork || opts.Boot != "" || persistent || provisioningConflict || liveOptions || opts.DiagnoseProvisioning || opts.ProbeRecovery || opts.RestoreLog != "" || opts.RuntimeLog != "") {
		return errors.New("run one standalone check without a guest")
	}

	if opts.ProbeRecovery && (opts.Boot == "" || provisioningConflict || persistent || opts.DiagnoseProvisioning || opts.Firmware != "" || opts.RestoreLog != "") {
		return errors.New("recovery probe requires an existing installation without another startup mode")
	}

	if opts.PowerHold != 0 && (opts.PowerHold < 100*time.Millisecond || opts.PowerHold > 3*time.Second || opts.ShutdownGrace > 0 && opts.PowerHold.Milliseconds() >= opts.ShutdownGrace.Milliseconds()) {
		return errors.New("invalid power key pulse duration")
	}

	if opts.RuntimeLog != "" && !opts.DiagnoseProvisioning {
		return errors.New("runtime logs require provisioning diagnostics")
	}

	if opts.VerifyProvisioning && !opts.ProvisionSession {
		return errors.New("verification requires a provisioning session")
	}

	if opts.PVG && opts.Boot == "" {
		return errors.New("PVG requires an existing disk boot")
	}

	if opts.TCPMode != "" && ((!opts.Network && !opts.ProvisionSession) || (opts.TCPMode != "compat" && opts.TCPMode != "standard" && opts.TCPMode != "software" && opts.TCPMode != "wire" && opts.TCPMode != "minimal" && opts.TCPMode != "offload" && opts.TCPMode != "split")) {
		return errors.New("expected a network boot using compat, standard, software, wire, minimal, offload or split TCP mode")
	}

	if opts.ShutdownGrace != 0 && (opts.ShutdownGrace < time.Second || opts.ShutdownGrace > 5*time.Minute) {
		return errors.New("shutdown grace outside 1s to 5m")
	}

	if opts.DiagnoseProvisioning {
		if opts.Boot == "" && opts.RestoreLog == "" && opts.RuntimeLog == "" || provisioningConflict || liveOptions || persistent {
			return errors.New("provisioning diagnostics require only a restore log, an installation, or both")
		}

		if opts.Boot == "" {
			return opts.provisionReports("", provisionState{}, os.Stdout)
		}
	}

	if persistent {
		if opts.Boot == "" || opts.ProvisionSession && opts.ResumeMacOS || provisioningConflict || opts.Firmware != "" || opts.RestoreLog != "" {
			return errors.New("choose one persistent session on an existing installation without firmware, restore, trial or repair options")
		}

		if opts.ProvisionSession {
			opts.Watch = true
			opts.Input = true
			opts.Network = true
			opts.WallClock = true
		}
	}

	if opts.RestoreLocalPolicy && (!opts.Install || opts.Boot != "" || opts.Restore == "") {
		return errors.New("normal policy negotiation requires a fresh restore installation")
	}

	if opts.Input && !opts.Watch {
		return errors.New("input requires a preview window")
	}

	if (opts.Input || opts.WallClock) && (opts.InspectISC || (!opts.Install && opts.Boot == "")) {
		return errors.New("input and wall clock require a live boot or install")
	}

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

	if WorkerSHA != "" && !opts.DiagnoseProvisioning && !opts.InspectISC {
		self, err = verifiedWorker(self, WorkerSHA)
		if err != nil {
			return err
		}
	}

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	if opts.Boot != "" {
		machine, err := openInstalledMachine(opts.Boot)
		if err != nil {
			return err
		}

		defer machine.Close()

		if opts.DiagnoseProvisioning {
			state, inventoryErr := inspectProvisioning(machine.dir, os.Stdout)

			logErr := opts.provisionReports(machine.dir, state, os.Stdout)
			return errors.Join(inventoryErr, logErr)
		}

		if opts.ProbeRecovery {
			state, err := inspectProvisioning(machine.dir, os.Stderr)
			if err != nil {
				return err
			}

			err = state.ready(false)
			if err != nil {
				return err
			}

			if state.bank.command == "" {
				return errors.New("no existing recovery command to probe")
			}

			opts.Firmware = "installed"
			opts.bootEvidence = state.payloads
			opts.probeBefore = state
		}

		if opts.ProvisionSession || opts.ResumeMacOS {
			return provisionSession(ctx, self, machine.dir, opts)
		}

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
	case opts.CheckNetwork:
		message = "Checking DHCP and split TCP loopback"
		args = append(args, "network-check")
	case opts.CheckVulkan:
		message = "Checking offscreen Vulkan and PVG DeviceInfo writeback"
		args = append(args, "vulkan")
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

		session.experimentalPolicy = opts.RestoreLocalPolicy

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
			cmd.Env = append(cmd.Environ(), "MAGO_ARM64_WALL_CLOCK="+strconv.FormatBool(opts.WallClock), "MAGO_ARM64_RESTORE_CAPTURE="+restoreCapture)
			session.purple = &purpleProxy{ctx: child, dial: dialPurple}
			session.trace = &provisioningTrace{warnings: os.Stderr, machine: session.ecid, clock: ucrtClock{now: time.Now}}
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

	if session.trace != nil {
		session.trace.summary(os.Stderr)
	}

	err = session.restoreResult(protocolErr, childErr)
	if err != nil {
		return err
	}

	if !ui.Quiet {
		if session.media == nil {
			ui.Log.Stepln("macOS restore services verified | APFS ramdisk, launchd, VirtIO storage, restored_external QueryType")
			ui.Log.Subln("Stopped before installation. Private restore disks retained.")
		} else {
			ui.Log.Stepln("Restore transport completed and both disks were flushed. Startup remains unverified.")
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
			inventory, inventoryErr := inspectBootGroup(dir, volumeGroup(info.volume), os.Stderr)

			if fresh.experimentalPolicy {
				fmt.Fprintf(os.Stderr, "VMApple | policy checkpoint install=%s requests=%d signed_replies=%d matching_group=%t normal_entry=%t paired_entry=%t\n", filepath.Base(dir), fresh.normalRequests, fresh.normalReplies, inventory.matches(), inventory.normal, inventory.paired)

				if inventoryErr != nil {
					return fmt.Errorf("install %s preserved, cannot check policy: %w", filepath.Base(dir), inventoryErr)
				}

				err := selectProvisionedMacOS(dir, info, inventory)
				if err != nil {
					return fmt.Errorf("install %s preserved, automatic boot withheld: %w. Use --boot %s --inspect-preboot", filepath.Base(dir), err, filepath.Base(dir))
				}

				opts.bootEvidence = inventory.payloads
			}

			if inventoryErr != nil {
				fmt.Fprintf(os.Stderr, "VMApple | post-restore inventory incomplete: %v\n", inventoryErr)
			}
		}
	}

	if ui.Verbose {
		inspectBoot(dir, rom)

		if !opts.disposable() {
			defer reportBootVariables(dir, "after")
		}
	}

	if !ui.Quiet {
		ui.Log.Subf("Cold boot of %s using %s\n", filepath.Base(dir), filepath.Base(rom))

		if opts.Firmware == "" && !opts.disposable() {
			ui.Log.Subf("To retry without restoring, run %s -v arm64 --boot %s\n", filepath.Base(self), filepath.Base(dir))
		}

		ui.Log.Stepln("Attempting a cold boot from the restored disks (serial console)")
	}

	args := []string{"--single-process", "--ovm-arm64"}

	if ui.Verbose || opts.RestoreLocalPolicy || opts.Input || opts.ResumeMacOS || opts.disposable() {
		args = append(args, "--verbose")
	}

	mode := "cold-boot"

	if opts.disposable() {
		mode = "trial-boot"
	}

	timeout := opts.BootTimeout

	if timeout > 0 {
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeoutCause(ctx, timeout, errBootLimit)
		defer cancel()
	}

	// Reims opens relative paths in the worker's private capture directory.
	// Preserve the original meaning of both disk arguments when changing cwd.
	if opts.PVG && opts.CaptureDir != "" {
		rom, err = filepath.Abs(rom)
		if err != nil {
			return err
		}

		dir, err = filepath.Abs(dir)
		if err != nil {
			return err
		}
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
// allows the configured grace plus 25s for final capture and disk I/O.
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

		if opts.PVG {
			capture, err = filepath.Abs(capture)
			if err != nil {
				return err
			}

			cmd.Dir = capture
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

		if opts.PVG {
			fmt.Fprintf(report, "VMApple | Reims local diagnostics %s (raw renderer data)\n", reimsFile)
		}
	}

	if opts.ProbeRecovery {
		aux, readErr := readAux(dir, "aux.img")
		if readErr != nil {
			return readErr
		}

		trialBanks = append([]byte(nil), bankPair(aux)...)
		clear(aux)
		defer clear(trialBanks)
		fmt.Fprintln(report, "VMApple | recovery probe preserves both startup banks in RAM. Guest writes will be discarded.")
	} else if opts.TryMacOS {
		trialBanks, opts.bootEvidence, err = prepareStartupTrial(dir, report)
		if err != nil {
			return err
		}
	}

	// Inspect the same selected group after a persistent interactive
	// recovery session, even if recovery changes the next startup selection.
	if opts.Input && !opts.disposable() && !opts.ProvisionSession && !opts.ResumeMacOS {
		group, err := sessionGroup(dir)
		if err != nil {
			fmt.Fprintf(report, "VMApple | interactive policy inventory unavailable: %v\n", err)
		} else {
			if !opts.RestoreLocalPolicy {
				opts.bootEvidence = inspectSessionGroup(dir, group, "before", report)
			}

			defer inspectSessionGroup(dir, group, "after", report)
		}
	}

	var (
		evidence bootEvidence
		trace    *provisioningTrace
	)

	track := opts.RestoreLocalPolicy || opts.Input || opts.disposable() || opts.ResumeMacOS
	if track {
		cmd.Stderr = io.MultiWriter(report, &evidence)

		if opts.ProvisionSession || opts.ProbeRecovery {
			ecid, err := machineECID(dir)
			if err != nil {
				return err
			}

			trace = &provisioningTrace{warnings: os.Stderr, machine: ecid, clock: ucrtClock{now: time.Now}}
			cmd.Stderr = io.MultiWriter(report, &evidence, trace)
			defer trace.summary(report)
		}

		cmd.Stdout = cmd.Stderr
	}

	var probe trialISC

	if opts.ProbeRecovery {
		cmd.Stdout = &probe
		cmd.Env = append(cmd.Environ(), "MAGO_ARM64_PROBE_ISC=1")
	} else {
		cmd.Env = append(cmd.Environ(), "MAGO_ARM64_PROBE_ISC=0")
	}

	fmt.Fprintf(report, "VMApple | boot trial=%t network=%t timeout=%s\n", opts.disposable(), opts.Network, opts.BootTimeout)

	grace := opts.ShutdownGrace
	if grace == 0 {
		grace = 20 * time.Second
	}

	hold := opts.PowerHold
	if hold == 0 {
		hold = 150 * time.Millisecond
	}

	mode := opts.TCPMode
	if mode == "" {
		mode = "compat"
	}

	cmd.Env = append(cmd.Environ(),
		"MAGO_ARM64_TCP_MODE="+mode,
		"MAGO_ARM64_PVG_HZ="+strconv.Itoa(opts.PVGHz),
		"MAGO_ARM64_PVG="+strconv.FormatBool(opts.PVG),
		"MAGO_ARM64_POWER_HOLD_MS="+strconv.FormatInt(hold.Milliseconds(), 10),
		"MAGO_ARM64_SHUTDOWN_GRACE_MS="+strconv.FormatInt(grace.Milliseconds(), 10),
		"MAGO_ARM64_CONTROL=1",
		"MAGO_ARM64_WALL_CLOCK="+strconv.FormatBool(opts.WallClock),
		"MAGO_ARM64_INPUT="+strconv.FormatBool(opts.Input),
		"MAGO_ARM64_WATCH="+strconv.FormatBool(opts.Watch),
		"MAGO_ARM64_NAT="+strconv.FormatBool(opts.Network),
		"MAGO_ARM64_CAPTURE="+capture,
	)

	reader, writer, err := os.Pipe()
	if err != nil {
		return err
	}

	defer reader.Close()
	defer writer.Close()

	cmd.Stdin = reader
	cmd.WaitDelay = grace + 25*time.Second

	cmd.Cancel = func() error {
		fmt.Fprintf(report, "VMApple | %v, requesting guest shutdown (up to %s grace)\n", context.Cause(ctx), grace)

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

	if opts.disposable() {
		sent = make(chan error, 1)

		go func() {
			_, err := writer.Write(trialBanks)
			sent <- err
		}()
	}

	err = cmd.Wait()

	if opts.PVG && capture != "" {
		evidence.reims = summarizeReims(capture)

		if !track {
			fmt.Fprint(report, evidence.reims)
		}
	}

	fmt.Fprintf(report, "VMApple | supervisor child_exit=%d context=%v result=%v\n", cmd.ProcessState.ExitCode(), ctx.Err(), err)

	if opts.session != nil {
		// Wait has drained the child's output. Inventory the closed disks
		// while the per-VM lock and runtime.log are both still held.
		opts.session.check(dir, report)
	}

	if opts.ProbeRecovery {
		evidence.diagnostics.trial = probe.inspect(dir, volumeGroup(opts.probeBefore.bank.volume), opts.probeBefore.bootGroup)
	}

	if capture != "" && (opts.ProbeRecovery || opts.ProvisionSession || opts.VerifyProvisioning) {
		reportErr := opts.saveGuestReport(capture, &evidence, trace)
		if reportErr != nil {
			fmt.Fprintf(report, "VMApple | could not write provisioning.txt: %v\n", reportErr)
		}
	}

	if sent != nil {
		sendErr := <-sent
		if sendErr != nil && (ctx.Err() == nil || errors.Is(context.Cause(ctx), errBootLimit)) {
			return errors.Join(err, fmt.Errorf("sending startup trial: %w", sendErr))
		}
	}

	// exec.CommandContext can return DeadlineExceeded even when the child
	// handled EOF, finalized storage and exited successfully. Only our own
	// timer can complete the session this way. Preserve parent cancellation.
	if track {
		confirmed := evidence.report(opts.bootEvidence, report)
		if (opts.RestoreLocalPolicy || opts.ResumeMacOS || opts.VerifyProvisioning && opts.TryMacOS) && !confirmed && (err == nil || bootLimitCompleted(ctx, cmd.ProcessState.Success(), err)) {
			return errors.New("install preserved, installed macOS login or setup unconfirmed. Check boot evidence before retrying")
		}
	}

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

func sessionGroup(dir string) (string, error) {
	aux, err := readAux(dir, "aux.img")
	if err != nil {
		return "", err
	}

	info, err := currentCHRP(bankPair(aux), false)
	if err != nil {
		return "", err
	}

	return volumeGroup(info.volume), nil
}

func inspectSessionGroup(dir, group, stage string, report io.Writer) []bootExtents {
	state, err := inspectBootGroup(dir, group, report)
	if err != nil {
		fmt.Fprintf(report, "VMApple | %s inventory incomplete: %v\n", stage, err)

		return nil
	}

	fmt.Fprintf(report, "VMApple | session policy stage=%s group=%s matching=%t normal_entry=%t paired_entry=%t (entry checks only)\n", stage, group, state.matches(), state.normal, state.paired)

	return state.payloads
}

func prepareStartupTrial(dir string, report io.Writer) ([]byte, []bootExtents, error) {
	aux, err := readAux(dir, "aux.img")
	if err != nil {
		return nil, nil, err
	}

	trialBanks, err := startupTrial(bankPair(aux))
	if err != nil {
		return nil, nil, fmt.Errorf("normal startup trial: %w", err)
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
			return nil, nil, err
		}

		group = volumeGroup(info.volume)
		fmt.Fprintf(report, "VMApple | trial bank=%d %s recovery_command=false\n", index, info)
	}

	// Log the baseline with the trial results even if capture is disabled.
	return trialBanks, inspectSessionGroup(dir, group, "preflight", report), nil
}

func bootLimitCompleted(ctx context.Context, success bool, err error) bool {
	return success && errors.Is(context.Cause(ctx), errBootLimit) && (err == nil || errors.Is(err, context.DeadlineExceeded))
}

func (opts Options) disposable() bool {
	return opts.TryMacOS || opts.ProbeRecovery
}
