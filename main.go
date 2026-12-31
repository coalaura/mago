package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/urfave/cli/v3"

	"github.com/coalaura/mago/arm64"
	"github.com/coalaura/mago/internal/ui"
)

type options struct {
	action, dir, mode, gpu, audio, source, output, script            string
	args                                                             []string
	mounts                                                           []mount
	install, temporary, license, clt, stdin, force, json, autoLogin  bool
	restorePolicy, wallClock, input                                  bool
	diagnoseProvisioning, provisionSession, resumeMacOS              bool
	verifyProvisioning                                               bool
	pvgHz                                                            int
	tcpMode                                                          string
	pvg, checkVulkan, checkNetwork                                   bool
	shutdownGrace, powerHold                                         time.Duration
	repairOnly, repairBoot, inspectISC, tryMacOS, probeRecovery      bool
	nvramFrom, restoreLog, runtimeLog                                string
	cpus, memory, disk, iterations                                   int
	user, resolution, macos, kernel, initrd, firmware, restore, boot string
	timeout                                                          time.Duration
	network                                                          bool
	captureDir                                                       string
}

type exitCode int

var (
	version    = "dev"
	interrupts = make(chan os.Signal, 2)
)

func (code exitCode) Error() string {
	return fmt.Sprintf("exit %d", code)
}

func main() {
	if os.Getenv("MAGO_VMM_PROCESS") == "1" && len(os.Args) > 1 && os.Args[1] == "--single-process" {
		os.Unsetenv("MAGO_VMM_PROCESS")

		nativeMain()

		os.Exit(1)
	}

	err := cliRun(os.Args, execute)

	code, ok := errors.AsType[exitCode](err)
	if ok {
		os.Exit(int(code))
	}

	if err != nil {
		ui.Log.Errorln(err)

		if errors.Is(err, context.Canceled) {
			os.Exit(130)
		}

		os.Exit(1)
	}
}

func cliRun(argv []string, run func(context.Context, options) error) error {
	var tail []string

	sep := slices.Index(argv, "--")
	if sep >= 0 {
		tail = argv[sep+1:]
		argv = argv[:sep]
	}

	command := &cli.Command{
		Name:            "mago",
		Usage:           "Run a local macOS Tahoe virtual machine",
		Version:         version,
		HideHelpCommand: true,
		Flags: []cli.Flag{
			&cli.BoolFlag{
				Name:    "verbose",
				Aliases: []string{"v"},
				Usage:   "Show additional diagnostic events",
			},
			&cli.BoolFlag{
				Name:    "quiet",
				Aliases: []string{"q"},
				Usage:   "Suppress progress messages",
			},
		},
	}

	add := func(name, usage string, flags ...cli.Flag) {
		argUsage := "[directory]"

		switch name {
		case "arm64":
			argUsage = ""
		case "run":
			argUsage += " -- program [args...]"
		case "ssh":
			argUsage += " [command]"
		}

		child := &cli.Command{
			Name:                      name,
			DisableSliceFlagSeparator: true,
			Usage:                     usage,
			ArgsUsage:                 argUsage,
			Flags:                     flags,
			Action: func(ctx context.Context, cmd *cli.Command) error {
				ui.Configure(cmd.Bool("quiet"), cmd.Bool("verbose"))
				defer ui.Progress.Clear()

				opts, err := parse(cmd, tail)
				if err != nil {
					return err
				}

				return run(ctx, opts)
			},
		}

		command.Commands = append(command.Commands, child)
	}

	cpus := func() cli.Flag {
		return &cli.IntFlag{
			Name:        "cpus",
			HideDefault: true,
			Usage:       "Virtual processors (1-32)",
		}
	}

	memory := func() cli.Flag {
		return &cli.IntFlag{
			Name:        "memory",
			HideDefault: true,
			Usage:       "Guest memory in GiB (8-128)",
		}
	}

	screen := func() cli.Flag {
		return &cli.StringFlag{
			Name:  "resolution",
			Usage: "Desktop size, e.g. 1920x1080",
		}
	}

	tools := func() cli.Flag {
		return &cli.BoolFlag{
			Name:  "xcode-clt",
			Usage: "Install and verify Apple Command Line Tools",
		}
	}

	password := func() cli.Flag {
		return &cli.BoolFlag{
			Name:  "password-stdin",
			Usage: "Read the macOS password from standard input",
		}
	}

	gpu := func() cli.Flag {
		return &cli.StringFlag{
			Name:        "gpu",
			Value:       "auto",
			HideDefault: true,
			Usage:       "Experimental shared Vulkan graphics (auto, shared, off). Defaults to auto for desktop, off otherwise",
		}
	}

	audio := func() cli.Flag {
		return &cli.StringFlag{
			Name:        "audio",
			Value:       "auto",
			HideDefault: true,
			Usage:       "Stereo output (auto, host, silent, off). Auto plays on the native desktop and stays silent otherwise",
		}
	}

	mountRO := func() cli.Flag {
		return &cli.StringSliceFlag{
			Name:  "mount",
			Usage: "Share `NAME=DIR` read-only at /Volumes/mago-NAME (experimental VirtioFS)",
		}
	}

	mountRW := func() cli.Flag {
		return &cli.StringSliceFlag{
			Name:  "mount-rw",
			Usage: "Share `NAME=DIR` read-write at /Volumes/mago-NAME (experimental VirtioFS, host changes persist)",
		}
	}

	script := func() cli.Flag {
		return &cli.StringFlag{
			Name:  "script",
			Usage: "Run a local Bash script in the guest",
		}
	}

	timeout := func(seconds int) cli.Flag {
		return &cli.IntFlag{
			Name:  "timeout",
			Usage: "Deadline in seconds",
			Value: seconds,
		}
	}

	add("create", "Install and verify a new VM", cpus(), memory(), screen(), tools(), password(), &cli.StringFlag{
		Name:  "macos",
		Usage: "Exact Tahoe version (e.g. 26.7.5). Defaults to the latest compatible release",
	}, &cli.BoolFlag{
		Name:  "watch",
		Usage: "Show installation in a view-only window",
	}, &cli.IntFlag{
		Name:        "disk",
		HideDefault: true,
		Usage:       fmt.Sprintf("Sparse disk capacity in GiB (%d-%d, default %d)", minDiskGiB, maxDiskGiB, defaultDiskGiB),
	}, &cli.StringFlag{
		Name:  "user",
		Usage: "Guest account name",
	}, &cli.BoolFlag{
		Name:     "accept-license",
		Usage:    "Accept Apple's macOS license for this installation",
		Required: true,
	})

	add("provision", "Install tools or run a persistent setup script", tools(), password(), script())

	add("start", "Boot in the foreground", cpus(), memory(), screen(), gpu(), audio(), mountRO(), mountRW(), password(), &cli.BoolFlag{
		Name:  "auto-login",
		Usage: "Sign in once with the saved password. Esc returns manual control",
	}, &cli.BoolFlag{
		Name:  "headless",
		Usage: "Run without a display",
	}, &cli.BoolFlag{
		Name:  "vnc",
		Usage: "Listen on loopback for VNC",
	}, &cli.BoolFlag{
		Name:  "temporary",
		Usage: "Discard VM disk writes on shutdown",
	})

	add("stop", "Shut down and wait for the VM", timeout(120), &cli.BoolFlag{
		Name:  "force",
		Usage: "Force power off, potentially losing data",
	})

	add("status", "Show machine configuration and runtime state", &cli.BoolFlag{
		Name:  "json",
		Usage: "Print machine-readable JSON",
	})

	add("wait", "Wait for SSH and requested mounts", timeout(600))
	add("ssh", "Open a guest shell or run a remote command")
	add("password", "Print the saved macOS login password to stdout")

	add("run", "Execute a job in a disposable guest", cpus(), memory(), timeout(3600), script(), gpu(), audio(), mountRO(), mountRW(), password(), &cli.StringFlag{
		Name:  "source",
		Usage: "Copy a host directory into the guest workspace",
	}, &cli.StringFlag{
		Name:  "artifacts",
		Usage: "Collect the artifacts directory into a new .tar file",
	})

	add("arm64", "Test ARM64 translation, VMApple firmware, Linux and XNU (experimental)", &cli.StringFlag{
		Name:  "boot",
		Usage: "Cold-boot an existing ARM64 installation by name (install-<id> under .mago/arm64)",
	}, &cli.BoolFlag{
		Name:  "diagnose-provisioning",
		Usage: "Read-only summary with --boot, --restore-log and/or --runtime-log. Omits identifiers, raw log text and certificate data",
	}, &cli.BoolFlag{
		Name:  "provision-session",
		Usage: "Persistent guest activation session on an existing --boot installation with missing policy. Enables display, input, network and host clock. Backs up AUX only",
	}, &cli.BoolFlag{
		Name:  "resume-macos",
		Usage: "Persist normal startup after guest provisioning on an existing --boot installation. Backs up AUX before removing a recovery command",
	}, &cli.BoolFlag{
		Name:  "probe-recovery",
		Usage: "Test the existing recovery startup command with both disks read-only. Guest changes are discarded. Use --network to allow outbound traffic",
	}, &cli.BoolFlag{
		Name:  "try-macos",
		Usage: "With --boot, try normal startup without the recovery command. Both disk images stay read-only and guest changes are discarded",
	}, &cli.BoolFlag{
		Name:  "check-network",
		Usage: "Test DHCP and split TCP with synthetic packets and a local listener, without a guest or external server",
	}, &cli.IntFlag{
		Name:  "pvg-hz",
		Usage: "Limit PVG display polling to 5–120 Hz (default 60). Try 12 for a software CPU",
	}, &cli.BoolFlag{
		Name:  "check-vulkan",
		Usage: "Check offscreen Vulkan and PVG DeviceInfo, completion and IRQ without starting a guest",
	}, &cli.BoolFlag{
		Name:  "pvg",
		Usage: "Experimental ARM64 Vulkan display for an existing disk boot. Requires a Vulkan driver",
	}, &cli.BoolFlag{
		Name:  "network",
		Usage: "On disk boot (including after --install), enable VirtIO networking via user-mode NAT (outbound host network access)",
	}, &cli.StringFlag{
		Name:  "tcp-mode",
		Usage: "VirtIO NAT TCP mode with --network or --provision-session. compat (default) declines window scaling, standard preserves TCP options, software preserves options and disables checksum hints, wire also delivers exact IPv4 lengths and uses a single source of TCP retransmissions, minimal uses software checksums and negotiates MSS only on plain SYNs, offload negotiates bidirectional checksum assistance, split uses smoltcp for public IPv4 HTTPS",
	}, &cli.DurationFlag{
		Name:  "power-hold",
		Usage: "Disk boot power key pulse (100ms to 3s, shorter than shutdown grace, default 150ms)",
	}, &cli.DurationFlag{
		Name:        "shutdown-grace",
		HideDefault: true,
		Usage:       "Wait for guest shutdown after a stop request (1s to 5m, default 20s)",
	}, &cli.BoolFlag{
		Name:  "verify-provisioning",
		Usage: "After --provision-session creates a normal policy, run a separate read-only macOS trial with its own boot timeout",
	}, &cli.StringFlag{
		Name:  "capture-dir",
		Usage: "Save disk runtime.log and changed boot video PNGs (--boot or --install), plus separate restore frames on --install",
	}, &cli.DurationFlag{
		Name:  "boot-timeout",
		Value: 30 * time.Minute,
		Usage: "On disk boot (including after --install), request shutdown after this duration (e.g. 45m, 0 disables)",
	}, &cli.BoolFlag{
		Name:    "inspect-isc",
		Aliases: []string{"inspect-preboot"},
		Usage:   "With --boot, inspect Preboot and iSCPreboot read-only and exit without starting firmware",
	}, &cli.StringFlag{
		Name:  "runtime-log",
		Usage: "With --diagnose-provisioning, analyze a disk runtime.log separately from any --restore-log",
	}, &cli.StringFlag{
		Name:  "restore-log",
		Usage: "With --inspect-isc or --diagnose-provisioning, inspect an existing install or boot log",
	}, &cli.StringFlag{
		Name:  "nvram-from",
		Usage: "With --boot, migrate original aux-before-boot-*.img NVRAM once (preview only with --inspect-isc)",
	}, &cli.BoolFlag{
		Name:  "repair-boot-only",
		Usage: "With --boot, check the installed group, repair the boot slot and migrate NVRAM with an AUX backup, then exit. May request Apple personalization. Does not create LocalPolicy",
	}, &cli.BoolFlag{
		Name:  "repair-boot",
		Usage: "With --boot, request a new Apple ticket for a missing boot nonce and back up AUX before repair",
	}, &cli.StringFlag{
		Name:  "restore",
		Usage: "Boot macOS 27.3.1 restore services (apple or local " + arm64.IPSWBuild + " IPSW). Probe only by default",
	}, &cli.BoolFlag{
		Name:  "restore-local-policy",
		Usage: "Experimental fresh install. Request normal policy, require its entry, back up AUX before clearing a recovery command and check login or setup",
	}, &cli.BoolFlag{
		Name:  "wall-clock",
		Usage: "Use host monotonic time from reset. By default installs switch gradually after USB mux negotiation and disk boots use virtual time",
	}, &cli.BoolFlag{
		Name:  "input",
		Usage: "With --watch, attach experimental VirtIO keyboard and tablet during disk boot",
	}, &cli.BoolFlag{
		Name:  "install",
		Usage: "Start experimental erase restore on a fresh 64 GiB sparse disk. Requires Apple signing online and enables a restore-only Apple HTTPS relay",
	}, &cli.BoolFlag{
		Name:  "accept-license",
		Usage: "Accept Apple's macOS license for this installation",
	}, &cli.BoolFlag{
		Name:  "watch",
		Usage: "Show the guest framebuffer (view only unless --input is set for disk boot)",
	}, &cli.StringFlag{
		Name:  "firmware",
		Usage: "VMApple ROM (apple, local raw image, or installed with --boot). Disk boots prefer installed firmware",
	}, &cli.StringFlag{
		Name:  "kernel",
		Usage: "Boot an uncompressed ARM64 Linux Image",
	}, &cli.StringFlag{
		Name:  "initrd",
		Usage: "Load an initramfs with the kernel",
	}, &cli.IntFlag{
		Name:        "bench",
		HideDefault: true,
		Usage:       "Run benchmarks with N iterations per workload (1-100000000)",
	})

	return command.Run(context.Background(), argv)
}

func parse(cmd *cli.Command, tail []string) (options, error) {
	args := cmd.Args().Slice()

	if cmd.Name == "arm64" {
		if len(args) != 0 || len(tail) != 0 {
			return options{}, errors.New("arm64 takes no positional arguments")
		}

		opts := options{
			action:               cmd.Name,
			firmware:             cmd.String("firmware"),
			restore:              cmd.String("restore"),
			boot:                 cmd.String("boot"),
			timeout:              cmd.Duration("boot-timeout"),
			tcpMode:              cmd.String("tcp-mode"),
			pvg:                  cmd.Bool("pvg"),
			checkNetwork:         cmd.Bool("check-network"),
			pvgHz:                cmd.Int("pvg-hz"),
			checkVulkan:          cmd.Bool("check-vulkan"),
			powerHold:            cmd.Duration("power-hold"),
			shutdownGrace:        cmd.Duration("shutdown-grace"),
			verifyProvisioning:   cmd.Bool("verify-provisioning"),
			network:              cmd.Bool("network"),
			restorePolicy:        cmd.Bool("restore-local-policy"),
			diagnoseProvisioning: cmd.Bool("diagnose-provisioning"),
			provisionSession:     cmd.Bool("provision-session"),
			resumeMacOS:          cmd.Bool("resume-macos"),
			wallClock:            cmd.Bool("wall-clock"),
			input:                cmd.Bool("input"),
			probeRecovery:        cmd.Bool("probe-recovery"),
			tryMacOS:             cmd.Bool("try-macos"),
			captureDir:           cmd.String("capture-dir"),
			repairOnly:           cmd.Bool("repair-boot-only"),
			repairBoot:           cmd.Bool("repair-boot"),
			inspectISC:           cmd.Bool("inspect-isc"),
			restoreLog:           cmd.String("restore-log"),
			runtimeLog:           cmd.String("runtime-log"),
			nvramFrom:            cmd.String("nvram-from"),
			install:              cmd.Bool("install"),
			license:              cmd.Bool("accept-license"),
			kernel:               cmd.String("kernel"),
			initrd:               cmd.String("initrd"),
			iterations:           cmd.Int("bench"),
		}

		if cmd.Bool("watch") {
			opts.mode = "watch"
		}

		bench := cmd.IsSet("bench")
		firmwareSet := cmd.IsSet("firmware")
		restoreSet := cmd.IsSet("restore")
		kernelSet := cmd.IsSet("kernel")
		initrdSet := cmd.IsSet("initrd")
		bootSet := cmd.IsSet("boot")
		restoreOptions := opts.install || opts.license || (!bootSet && opts.mode == "watch")
		bootConflict := restoreSet || kernelSet || initrdSet || bench || restoreOptions
		liveBootOptions := opts.pvg || cmd.IsSet("power-hold") || cmd.IsSet("shutdown-grace") || cmd.IsSet("tcp-mode") || opts.wallClock || opts.input || (bootSet && opts.mode == "watch") || cmd.IsSet("boot-timeout") || cmd.IsSet("capture-dir") || cmd.IsSet("network")
		bootModeConflict := opts.inspectISC || opts.repairBoot || cmd.IsSet("nvram-from")
		persistent := opts.provisionSession || opts.resumeMacOS
		provisioningConflict := bootModeConflict || opts.tryMacOS || opts.repairOnly || firmwareSet || bootConflict || opts.restorePolicy

		if opts.provisionSession {
			flags := []string{"watch", "input", "wall-clock", "network"}

			for _, flag := range flags {
				if cmd.IsSet(flag) && !cmd.Bool(flag) {
					return options{}, fmt.Errorf("--provision-session requires --%s enabled", flag)
				}
			}
		}

		switch {
		case cmd.IsSet("pvg-hz") && (!opts.pvg || opts.pvgHz < 5 || opts.pvgHz > 120):
			return options{}, errors.New("--pvg-hz requires --pvg and a rate between 5 and 120")
		case (opts.checkVulkan || opts.checkNetwork) && (opts.checkNetwork && opts.checkVulkan || bootSet || liveBootOptions || bootConflict || firmwareSet || persistent || bootModeConflict || opts.diagnoseProvisioning || opts.probeRecovery || opts.tryMacOS || opts.repairOnly || opts.restorePolicy || opts.restoreLog != "" || opts.runtimeLog != ""):
			return options{}, errors.New("run one standalone check without a guest")
		case opts.pvg && !bootSet:
			return options{}, errors.New("--pvg requires --boot")
		case opts.probeRecovery && (!bootSet || provisioningConflict || persistent || opts.diagnoseProvisioning):
			return options{}, errors.New("--probe-recovery requires --boot without another startup mode, repair or firmware override")
		case cmd.IsSet("power-hold") && (opts.powerHold < 100*time.Millisecond || opts.powerHold > 3*time.Second || opts.shutdownGrace > 0 && opts.powerHold.Milliseconds() >= opts.shutdownGrace.Milliseconds()):
			return options{}, errors.New("--power-hold must be 100ms to 3s and shorter than --shutdown-grace")
		case cmd.IsSet("runtime-log") && (!opts.diagnoseProvisioning || strings.TrimSpace(opts.runtimeLog) == ""):
			return options{}, errors.New("--runtime-log requires a filename and --diagnose-provisioning")
		case opts.diagnoseProvisioning && ((!bootSet && !cmd.IsSet("restore-log") && !cmd.IsSet("runtime-log")) || liveBootOptions || provisioningConflict || persistent):
			return options{}, errors.New("--diagnose-provisioning requires --restore-log, --runtime-log or --boot, without live, repair or restore options")
		case persistent && (!bootSet || opts.provisionSession && opts.resumeMacOS || provisioningConflict):
			return options{}, errors.New("use either --provision-session or --resume-macos with an existing --boot installation and no other startup mode")
		case opts.restorePolicy && !opts.install:
			return options{}, errors.New("--restore-local-policy requires --install")
		case opts.input && opts.mode != "watch" && !opts.provisionSession:
			return options{}, errors.New("--input requires --watch")
		case opts.repairOnly && (!bootSet || bootModeConflict || liveBootOptions || opts.tryMacOS || firmwareSet):
			return options{}, errors.New("--repair-boot-only requires --boot without inspection, migration, firmware or live boot options")
		case cmd.IsSet("restore-log") && (!opts.inspectISC && !opts.diagnoseProvisioning || strings.TrimSpace(opts.restoreLog) == ""):
			return options{}, errors.New("--restore-log requires a filename and --inspect-isc or --diagnose-provisioning")
		case opts.tryMacOS && (!bootSet || bootModeConflict):
			return options{}, errors.New("--try-macos requires --boot and excludes --inspect-isc, --repair-boot and --nvram-from")
		case liveBootOptions && ((!bootSet && !opts.install) || opts.inspectISC):
			return options{}, errors.New("live boot options require --boot or --install without inspection")
		case cmd.IsSet("capture-dir") && strings.TrimSpace(opts.captureDir) == "":
			return options{}, errors.New("--capture-dir needs a directory")
		case opts.verifyProvisioning && !opts.provisionSession:
			return options{}, errors.New("--verify-provisioning requires --provision-session")
		case cmd.IsSet("tcp-mode") && !opts.network && !opts.provisionSession:
			return options{}, errors.New("--tcp-mode requires --network or --provision-session")
		case cmd.IsSet("tcp-mode") && opts.tcpMode != "compat" && opts.tcpMode != "software" && opts.tcpMode != "standard" && opts.tcpMode != "wire" && opts.tcpMode != "minimal" && opts.tcpMode != "offload" && opts.tcpMode != "split":
			return options{}, errors.New("--tcp-mode must be compat, standard, software, wire, minimal, offload or split")
		case cmd.IsSet("shutdown-grace") && (opts.shutdownGrace < time.Second || opts.shutdownGrace > 5*time.Minute):
			return options{}, errors.New("--shutdown-grace must be between 1s and 5m")
		case opts.timeout < 0:
			return options{}, errors.New("--boot-timeout must be nonnegative")
		case (opts.inspectISC || cmd.IsSet("nvram-from")) && !bootSet:
			return options{}, errors.New("--inspect-isc and --nvram-from require --boot")
		case cmd.IsSet("nvram-from") && strings.TrimSpace(opts.nvramFrom) == "":
			return options{}, errors.New("--nvram-from requires a backup filename")
		case opts.inspectISC && (opts.repairBoot || firmwareSet):
			return options{}, errors.New("--inspect-isc cannot launch firmware or repair boots")
		case opts.repairBoot && opts.nvramFrom != "":
			return options{}, errors.New("use a repaired AUX before --nvram-from")
		case opts.repairBoot && !bootSet:
			return options{}, errors.New("--repair-boot requires --boot")
		case bootSet && strings.TrimSpace(opts.boot) == "":
			return options{}, errors.New("--boot requires an installation name")
		case bootSet && bootConflict:
			return options{}, errors.New("--boot cannot be combined with restore, Linux or benchmark options")
		case !restoreSet && restoreOptions:
			return options{}, errors.New("--install and --accept-license require --restore. Use --watch with --restore or --boot")
		case opts.install && !opts.license:
			return options{}, errors.New("--install requires --accept-license")
		case opts.license && !opts.install:
			return options{}, errors.New("--accept-license requires --install")
		case restoreSet && strings.TrimSpace(opts.restore) == "":
			return options{}, errors.New("--restore requires apple or a " + arm64.IPSWBuild + " IPSW path")
		case restoreSet && (firmwareSet || bench || kernelSet || initrdSet):
			return options{}, errors.New("--restore cannot be combined with --firmware, --kernel, --initrd or --bench")
		case !bootSet && opts.firmware == "installed":
			return options{}, errors.New("--firmware installed requires --boot")
		case firmwareSet && strings.TrimSpace(opts.firmware) == "":
			return options{}, errors.New("--firmware requires apple or a raw firmware path")
		case firmwareSet && (bench || kernelSet || initrdSet):
			return options{}, errors.New("--firmware cannot be combined with --kernel, --initrd or --bench")
		case kernelSet && opts.kernel == "":
			return options{}, errors.New("--kernel requires a Linux Image path")
		case initrdSet && (opts.kernel == "" || opts.initrd == ""):
			return options{}, errors.New("--initrd requires --kernel and a nonempty initramfs path")
		case bench && opts.kernel != "":
			return options{}, errors.New("--bench and --kernel cannot be combined")
		case bench && (opts.iterations < 1 || opts.iterations > 100_000_000):
			return options{}, errors.New("--bench requires 1-100000000 iterations")
		}

		return opts, nil
	}

	directory := "."

	if len(args) > 0 {
		directory = args[0]
		args = args[1:]
	}

	if cmd.Name == "ssh" {
		tail = append(args, tail...)
	} else if len(args) != 0 || (cmd.Name != "run" && len(tail) != 0) {
		return options{}, errors.New("expected one VM directory")
	}

	path, err := filepath.Abs(directory)
	if err != nil {
		return options{}, err
	}

	opts := options{
		action:     cmd.Name,
		dir:        filepath.Clean(path),
		mode:       "native",
		args:       tail,
		cpus:       cmd.Int("cpus"),
		memory:     cmd.Int("memory"),
		disk:       cmd.Int("disk"),
		user:       cmd.String("user"),
		macos:      cmd.String("macos"),
		resolution: cmd.String("resolution"),
		source:     cmd.String("source"),
		output:     cmd.String("artifacts"),
		script:     cmd.String("script"),
		clt:        cmd.Bool("xcode-clt"),
		stdin:      cmd.Bool("password-stdin"),
		autoLogin:  cmd.Bool("auto-login"),
		license:    cmd.Bool("accept-license"),
		temporary:  cmd.Bool("temporary") || cmd.Name == "run",
		force:      cmd.Bool("force"),
		json:       cmd.Bool("json"),
		timeout:    time.Duration(cmd.Int("timeout")) * time.Second,
	}

	if strings.ContainsAny(path, ",;\r\n\"%") {
		return opts, errors.New("unsupported character in VM directory")
	}

	if cmd.Bool("headless") || cmd.Name == "run" || cmd.Name == "provision" {
		opts.mode = "headless"
	}

	if cmd.Bool("vnc") {
		if opts.mode == "headless" {
			return opts, errors.New("--headless and --vnc are exclusive")
		}

		opts.mode = "vnc"
	}

	if opts.mode != "native" && opts.resolution != "" {
		return opts, errors.New("--resolution requires a native display")
	}

	if opts.autoLogin && opts.mode != "native" {
		return opts, errors.New("--auto-login requires a native display")
	}

	if cmd.Name == "start" || cmd.Name == "run" {
		opts.gpu, err = graphicsPolicy(cmd.Name, opts.mode, cmd.String("gpu"), cmd.IsSet("gpu"))
		if err != nil {
			return opts, err
		}

		opts.audio, err = audioMode(opts.mode, cmd.String("audio"))
		if err != nil {
			return opts, err
		}

		opts.mounts, err = parseMounts(cmd.StringSlice("mount"), cmd.StringSlice("mount-rw"))
		if err != nil {
			return opts, err
		}

		if opts.audio != "" && len(opts.mounts) >= maxShares {
			return opts, fmt.Errorf("audio supports at most %d mounts (use --audio off for more)", maxShares-1)
		}

		if opts.stdin && len(opts.mounts) == 0 && !opts.autoLogin {
			if cmd.Name == "start" {
				return opts, errors.New("--password-stdin requires --auto-login, --mount or --mount-rw")
			}

			return opts, errors.New("--password-stdin requires --mount or --mount-rw")
		}
	}

	if cmd.Name == "create" {
		if cmd.IsSet("macos") && !tahoeVersion.MatchString(opts.macos) {
			return opts, errors.New("--macos requires an exact Tahoe version from 26.6 onward (e.g. 26.7.5)")
		}

		opts.mode = "windowless"

		if cmd.Bool("watch") {
			opts.mode = "watch"
		}
	}

	if cmd.Name == "run" && (len(tail) > 0) == (opts.script != "") {
		return opts, errors.New("supply either --script FILE or -- PROGRAM [ARGS]")
	}

	if cmd.Name == "provision" && !opts.clt && opts.script == "" {
		return opts, errors.New("choose --script or --xcode-clt")
	}

	if cmd.IsSet("timeout") && (opts.timeout < time.Second || opts.timeout > 7*24*time.Hour) {
		return opts, errors.New("timeout must be 1-604800 seconds")
	}

	positiveFlags := []string{"cpus", "memory", "disk"}

	for _, key := range positiveFlags {
		if cmd.IsSet(key) && cmd.Int(key) <= 0 {
			return opts, fmt.Errorf("--%s must be positive", key)
		}
	}

	return opts, nil
}

func audioMode(display, audio string) (string, error) {
	switch audio {
	case "auto":
		if display == "native" {
			return "host", nil
		}

		return "silent", nil
	case "host", "silent":
		return audio, nil
	case "off":
		return "", nil
	default:
		return "", errors.New("--audio must be auto, host, silent or off")
	}
}

func execute(ctx context.Context, opts options) error {
	switch opts.action {
	case "status", "ssh", "wait", "stop", "password":
		return newMachine(opts).client(ctx)
	}

	if !nativeAvailable && (opts.action != "arm64" || arm64.WorkerSHA == "" && !opts.inspectISC && !opts.diagnoseProvisioning) {
		return errors.New("this development build has no embedded OpenVMM, run the native build first")
	}

	if opts.action == "arm64" {
		return arm64.Run(ctx, arm64.Options{
			Firmware:             opts.firmware,
			Restore:              opts.restore,
			Boot:                 opts.boot,
			BootTimeout:          opts.timeout,
			TCPMode:              opts.tcpMode,
			PVG:                  opts.pvg,
			PVGHz:                opts.pvgHz,
			CheckNetwork:         opts.checkNetwork,
			CheckVulkan:          opts.checkVulkan,
			ShutdownGrace:        opts.shutdownGrace,
			PowerHold:            opts.powerHold,
			ProbeRecovery:        opts.probeRecovery,
			VerifyProvisioning:   opts.verifyProvisioning,
			Network:              opts.network,
			RestoreLocalPolicy:   opts.restorePolicy,
			DiagnoseProvisioning: opts.diagnoseProvisioning,
			ProvisionSession:     opts.provisionSession,
			ResumeMacOS:          opts.resumeMacOS,
			WallClock:            opts.wallClock,
			Input:                opts.input,
			TryMacOS:             opts.tryMacOS,
			CaptureDir:           opts.captureDir,
			RepairOnly:           opts.repairOnly,
			RepairBoot:           opts.repairBoot,
			InspectISC:           opts.inspectISC,
			NVRAMFrom:            opts.nvramFrom,
			RestoreLog:           opts.restoreLog,
			RuntimeLog:           opts.runtimeLog,
			Install:              opts.install,
			Watch:                opts.mode == "watch",
			Kernel:               opts.kernel,
			Initrd:               opts.initrd,
			Iterations:           opts.iterations,
			Version:              version,
		})
	}

	_, err := bootFiles()
	if err != nil {
		return fmt.Errorf("verify embedded firmware: %w", err)
	}

	signal.Notify(interrupts, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(interrupts)

	return newMachine(opts).own(ctx)
}
