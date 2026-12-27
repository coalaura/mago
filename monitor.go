package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/ui"
)

type login struct {
	client   *ssh.Client
	err      error
	setupErr error
}

type monitor struct {
	recovery                              recoveryProgress
	vm                                    *machine
	spec                                  config
	phase                                 string
	receipt                               receipt
	began, timeChanged, nextTry, stopping time.Time
	stage, seen                           string
	serialSize                            int64
	connected                             bool
	confirmed                             bool
	warned                                bool
	result                                error
}

var (
	rendezvousPanic  = regexp.MustCompile(`panic\(cpu ([0-9]{1,3}) caller 0x[[:xdigit:]]+\): mp_rv_action\(\) (entry|exit): ([0-9]{1,3}) of ([0-9]{1,3}) responses`)
	console          = regexp.MustCompile(`Console is at 0x[0-9a-fA-F]+ \((\d+)x(\d+), bpp: (\d+), bytes/row: (\d+)\)`)
	screen           = regexp.MustCompile(`initialize_screen: b=([[:xdigit:]]+), w=([[:xdigit:]]+), h=([[:xdigit:]]+), r=([[:xdigit:]]+)`)
	bridge           = regexp.MustCompile(`Adding framebuffer memory 0x([[:xdigit:]]+) length 0x([[:xdigit:]]+) to PCI bridge`)
	controller       = regexp.MustCompile(`Allocated data for CPU (\d+)\b`)
	secondary        = regexp.MustCompile(`(?i)Started\s+cpu\s+(\d+)\b`)
	acknowledgements = regexp.MustCompile(`OVM EOM from=(\d+) to=(\d+) on=(\d+)\b`)

	labels = map[string]string{
		"LAUNCHD":     "Starting Recovery services",
		"RECOVERY":    "Recovery is ready",
		"GUARDED":     "Verified target disk",
		"FORMATTING":  "Formatting the new disk",
		"FORMATTED":   "Created APFS volume",
		"REUSED":      "Reusing the existing APFS volume",
		"PACKAGE":     "Checking the read-only installer disk",
		"STAGING":     "Checking the disposable installer disk",
		"STAGEFORMAT": "Formatting the disposable installer volume",
		"STAGEMOUNT":  "Verifying the disposable installer volume",
		"EXTRACTING":  "Extracting the installer app",
		"COPYING":     "Copying SharedSupport to the disposable volume",
		"CHECKSUM":    "Checking installer integrity",
		"INSTALLER":   "Running the Apple installer",
		"VERSION":     "Checking the installed system",
		"ACCOUNT":     "Configuring the guest account",
		"CONFIGURED":  "Account and SSH configured",
	}
)

// Only probe quickly during the first part of an automatic desktop login.
// Slow hosts and shutdown requests retain the full connection budget.
func (session *monitor) loginBannerWait(now time.Time) time.Duration {
	if session.vm.autoLogin && session.stopping.IsZero() && now.Sub(session.began) < 30*time.Second {
		return 600 * time.Millisecond
	}

	return 0
}

// A graphics fallback can restart the VM. Leave credentials untouched until
// the accelerator is ready, then share one password override with both steps.
func (vm *machine) setupGuest(ctx context.Context, client *ssh.Client, gpu bool, work string, desktop io.Writer) error {
	if gpu {
		ui.Log.Subln("Checking guest graphics")

		err := waitForGraphics(ctx, work)
		if err != nil {
			return err
		}
	}

	defer func() {
		vm.password = ""
	}()

	if len(vm.mounts) != 0 {
		ui.Log.Subln("Mounting host directories")

		err := vm.mountGuest(ctx, client)
		if err != nil {
			return err
		}
	}

	if desktop != nil && ctx.Err() == nil {
		ui.Log.Subln("Checking desktop login")
		vm.signIn(ctx, client, desktop, work)
	}

	return nil
}

func (vm *machine) monitor(ctx context.Context, hard <-chan struct{}, child *engine, phase string, receipt receipt, spec config) (evidence, error) {
	defer ui.Progress.Clear()

	session := &monitor{
		vm:          vm,
		spec:        spec,
		phase:       phase,
		receipt:     receipt,
		began:       time.Now(),
		timeChanged: time.Now(),
		stage:       "Booting macOS",
	}

	tick := time.NewTicker(400 * time.Millisecond)
	defer tick.Stop()

	attempts := make(chan login)
	finished := make(chan error, 1)

	lifetime, end := context.WithCancel(context.Background())
	defer end()

	jobCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	nextReport := session.began.Add(ui.ReportInterval())

	var (
		pending       bool
		running       bool
		stopRequested bool
		shutdown      <-chan error
		client        *ssh.Client
	)

	defer func() {
		if client != nil {
			client.Close()
		}
	}()

	interrupt := ctx.Done()

	for {
		select {
		case <-hard:
			child.kill()

			return evidence{}, errors.New("forced power off, no checkpoint advanced")
		case <-interrupt:
			interrupt = nil
			stopRequested = true
			nextReport = time.Now().Add(ui.ReportInterval())

			if vm.live.Port == 0 {
				ui.Log.Subln("Stopping at the next safe installer reboot or power off")
			} else {
				ui.Log.Subln("Requesting guest shutdown")
			}
		case status := <-child.finished:
			cancel()

			if running {
				select {
				case result := <-finished:
					session.result = result
				case <-time.After(5 * time.Second):
					session.result = errors.New("guest stopped during job")
				}
			}

			proof, err := session.final(status)
			if err != nil {
				return evidence{}, err
			}

			if phase == "ready" {
				ui.Log.Successln("Stopped " + filepath.Base(vm.dir))
			}

			return proof, session.result
		case attempt := <-attempts:
			pending = false

			if attempt.err != nil {
				ui.Debug("Waiting for SSH: %v", attempt.err)

				now := time.Now()
				if session.loginBannerWait(now) == 0 {
					session.nextTry = now.Add(time.Second)
				}

				continue
			}

			client = attempt.client

			if attempt.setupErr != nil {
				// A cancelled SSH session may already be closed. Reconnect for shutdown.
				client.Close()
				client = nil

				session.result = attempt.setupErr
				stopRequested = true

				continue
			}

			if stopRequested || ctx.Err() != nil {
				continue
			}

			if !session.connected && child.login != nil {
				ui.Debug("SSH identity verified at %s", time.Since(session.began).Round(time.Millisecond))
			}

			if !session.connected && (vm.live.SharedGPU || len(vm.mounts) != 0 || child.login != nil) {
				// Rejoin the login path only after startup checks. Until then keep
				// servicing signals and the engine without publishing readiness.
				session.connected = true
				session.result = errors.New("guest stopped during startup checks")
				pending = true

				go func(conn *ssh.Client, gpu bool, work string) {
					err := vm.setupGuest(jobCtx, conn, gpu, work, child.login)

					select {
					case attempts <- login{client: conn, setupErr: err}:
					case <-lifetime.Done():
					}
				}(client, vm.live.SharedGPU, vm.work)

				continue
			}

			if vm.live.SharedGPU {
				// A multi-adapter host may have changed since the firmware probe.
				current := vulkanName(tailFile(filepath.Join(vm.work, "openvmm.log"), 4<<20))
				if current != "" && current != vm.live.HostGPU {
					vm.live.HostGPU = current

					ui.Log.Subln("Active GPU  " + gpuLabel(current))
				}

				ui.Log.Subln("Guest registered the Reims accelerator")
			}

			session.connected = true
			session.result = nil

			vm.live.Mounts = vm.mounts
			vm.live.Ready = vm.action == "start"

			err := vm.publish()
			if err != nil {
				session.result = err
				stopRequested = true

				continue
			}

			ui.Log.Successln(fmt.Sprintf("SSH ready in %s on 127.0.0.1:%d", time.Since(session.began).Round(100*time.Millisecond), vm.live.Port))

			if vm.action == "start" {
				ui.Log.Subln("Press Ctrl+C to shut down")

				client.Close()
				client = nil

				continue
			}

			running = true

			switch vm.action {
			case "create":
				session.stage = "Verifying guest configuration"

				if vm.state.Tools {
					session.stage = "Checking guest configuration and Command Line Tools"
				}
			case "run":
				session.stage = "Running job"
			case "provision":
				session.stage = "Provisioning software"

				if vm.clt && vm.script == "" {
					session.stage = "Preparing Command Line Tools"
				}
			}

			go func(connection *ssh.Client) {
				timeout := vm.timeout
				if timeout <= 0 {
					timeout = time.Hour
				}

				operation, done := context.WithTimeout(jobCtx, timeout)
				defer done()

				if phase == "ready" {
					finished <- vm.job(operation, connection)

					return
				}

				err := vm.verifyGuest(operation, connection, phase)
				if err == nil && vm.state.Tools {
					err = vm.ensureTools(operation, connection, phase == "verify")
				}

				finished <- err
			}(client)
		case result := <-finished:
			running = false
			session.result = result
			stopRequested = true

			if client != nil {
				client.Close()
				client = nil
			}
		case err := <-shutdown:
			shutdown = nil

			if err != nil {
				ui.Debug("SSH shutdown returned %v", err)
			}
		case now := <-tick.C:
			elapsed := now.Sub(session.began)

			if !session.connected || vm.action != "start" || stopRequested {
				session.observe()
			}

			err := session.checkRecovery(now)
			if err != nil {
				child.kill()

				return evidence{}, err
			}

			// Do not redraw over a user command's stdout or stderr.
			streaming := running && ui.Progress.Live && (vm.action == "run" || vm.script != "" || ui.Verbose)
			if !streaming && !now.Before(nextReport) && (vm.action != "start" || !session.connected || stopRequested) {
				nextReport = now.Add(ui.ReportInterval())
				label := session.stage

				if stopRequested && vm.live.Port == 0 {
					label = "Waiting for a safe installer restart"
				} else if stopRequested {
					label = "Waiting for shutdown"
				} else if phase == "install" {
					label = "Installing macOS"
				}

				status := fmt.Sprintf("%s (%s elapsed)", label, elapsed.Round(time.Second))

				if !session.connected && now.Sub(session.timeChanged) >= 30*time.Second {
					status += fmt.Sprintf(", no new serial output for %s", now.Sub(session.timeChanged).Round(time.Second))
				}

				ui.UpdateProgress(status)
			}

			if session.stopping.IsZero() && stopRequested && vm.live.Port != 0 && !running {
				session.stopping = now
				nextReport = now.Add(ui.ReportInterval())
				session.stage = "Waiting for shutdown"

				ui.Log.Subln(session.stage)

				vm.live.Ready = false
				vm.publish()
			}

			if !session.stopping.IsZero() && now.Sub(session.stopping) > 90*time.Second {
				if vm.temporary {
					child.kill()

					return evidence{}, errors.New("shutdown deadline expired, discarded temporary overlay")
				}

				if !session.warned {
					ui.Log.Warnln("Guest has not powered off. Waiting to protect persistent writes. Use stop --force to terminate.")
					session.warned = true

				}
			}

			if vm.live.Port != 0 && !running && !pending && shutdown == nil && !now.Before(session.nextTry) && (!session.connected || stopRequested) {
				if client != nil && stopRequested {
					result := make(chan error, 1)
					shutdown = result

					go vm.shutdown(lifetime, client, result)

					client = nil
					session.nextTry = now.Add(20 * time.Second)
				} else {
					pending = true

					bannerWait := session.loginBannerWait(now)

					go func() {
						connection, err := vm.dialSSH(lifetime, phase == "verify", bannerWait)

						select {
						case attempts <- login{client: connection, err: err}:
						case <-lifetime.Done():
							if connection != nil {
								connection.Close()
							}
						}
					}()
				}
			}

			if !session.connected && vm.live.Port != 0 && elapsed > 10*time.Minute && !stopRequested {
				session.result = errors.New("SSH readiness timeout")
				stopRequested = true

				ui.Log.Warnln("SSH readiness timeout, attempting shutdown")
			}

			if vm.live.Port == 0 && elapsed > 2*time.Hour && !session.warned {
				ui.Log.Warnln("Installation exceeded two hours. Check the serial log before forcing a shutdown.")

				session.warned = true
			}
		}
	}
}

func (vm *machine) shutdown(ctx context.Context, client *ssh.Client, result chan<- error) {
	defer client.Close()

	deadline, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	result <- remote(deadline, client, "sudo -n /sbin/shutdown -h now", nil, io.Discard, io.Discard)
}

func (session *monitor) observe() {
	vm := session.vm
	path := filepath.Join(vm.work, "serial.log")

	info, err := os.Stat(path)
	if err != nil || info.Size() == session.serialSize {
		return
	}

	session.serialSize = info.Size()
	session.timeChanged = time.Now()

	raw := tailFile(path, 2<<20)

	if !session.confirmed && (vm.live.Mode == "native" || vm.live.Mode == "watch") && session.spec.Resolution != graphicsDefault {
		match, mismatch := displayMode(raw, session.spec.Resolution)
		if match || mismatch {
			value := session.spec.Resolution

			if mismatch {
				value = "device"
				ui.Log.Warnln("Firmware display mode differs from the requested size")
			}

			session.confirmed = host.WriteFile(filepath.Join(vm.work, "ovm-scanout"), []byte(value)) == nil
		}
	}

	if session.receipt.nonce != "" {
		if session.recovery.exited.IsZero() {
			match := recoveryExit.FindSubmatch(raw)
			if match != nil {
				session.recovery.exited = session.timeChanged
				session.recovery.reason = string(match[1])
			}
		}

		prefix := "MAGO1 " + session.receipt.nonce + " "

		for line := range strings.SplitSeq(string(raw), "\n") {
			_, value, ok := strings.Cut(line, prefix)
			if !ok {
				continue
			}

			tag := strings.TrimSpace(value)

			volumeID, hasVolume := strings.CutPrefix(tag, "VOLUMEID ")
			if hasVolume && vm.state.Volume == "" && validID(volumeID) {
				vm.state.Volume = volumeID

				err = host.SaveJSON(vm.statePath, vm.state)
				if err != nil {
					session.result = err
				}
			}

			if strings.Contains(session.seen, "|"+tag+"|") {
				continue
			}

			session.seen += "|" + tag + "|"
			session.recovery.lastMarker = session.timeChanged
			session.recovery.warned = false

			if tag == "INSTALLER" && !vm.state.Handoff {
				vm.state.Handoff = true

				err = host.SaveJSON(vm.statePath, vm.state)
				if err != nil {
					session.result = err
				}
			}

			message, ok := labels[tag]
			if ok {
				session.stage = message

				ui.Log.Subln(message)
			} else if strings.HasPrefix(tag, "FAILED") || tag == "DUPLICATE" {
				if session.recovery.failure == nil {
					// The guest's failure trap requests shutdown. Report the reason
					// once at exit, keeping the first, most specific failure.
					session.recovery.failure = recoveryFailure(tag, raw)
					session.stage = "Waiting for Recovery to power off after an error"

					ui.Log.Subln(session.stage)
				}
			} else {
				ui.Debug("Recovery %s", tag)
			}
		}
	}

	if !session.connected && session.stopping.IsZero() && vm.live.Port != 0 && session.stage == "Booting macOS" && bytes.Contains(raw, []byte("mount-complete volume Macintosh HD - Data,")) {
		session.stage = "Waiting for SSH"

		ui.Log.Subln(session.stage)
	}
}

func (session *monitor) final(status error) (evidence, error) {
	vm := session.vm
	work := vm.work

	session.observe()

	raw := tailFile(filepath.Join(work, "serial.log"), 64<<20)
	host := tailFile(filepath.Join(work, "openvmm.log"), 4<<20)

	text := string(raw)
	proof := evidence{verified: session.connected && session.result == nil}

	var exit *exec.ExitError

	proof.reset = errors.As(status, &exit) && exit.ExitCode() == 3 && bytes.Contains(host, []byte("guest halted reason=Reset"))
	proof.powerOff = status == nil && bytes.Contains(host, []byte("guest halted reason=PowerOff"))
	proof.unmounted = strings.Contains(text, "vfs_unmountall(system) end") && strings.Contains(text, "numMountedAPFSVolumes 0")

	mounted := strings.Contains(text, "mount-complete volume Macintosh HD - Data,")

	proof.lastInstaller = mounted && strings.Contains(text, "Should boot from 0. Macintosh HD (") && strings.Contains(text, "authenticate_root_with_chunklist: root image authenticated") && strings.Contains(text, "com.apple.recoveryosd: Aqua session established.")
	proof.display, _ = displayMode(raw, session.spec.Resolution)
	proof.hardware = mounted && strings.Contains(text, "Initialized Hyper-V Synthetic Storage") && strings.Contains(text, "Initialized Hyper-V Synthetic Networking") && cpuProof(raw, session.spec.CPUs)

	if session.receipt.nonce != "" {
		if session.recovery.failure != nil {
			return proof, session.recovery.failure
		}

		file, err := os.Open(filepath.Join(work, "tools.img"))
		if err != nil {
			return proof, err
		}

		defer file.Close()

		record, err := readAt(file, session.receipt.offset, 512)
		if err != nil {
			return proof, err
		}

		fields := strings.Fields(strings.SplitN(string(record), "\n", 2)[0])
		if len(fields) != 3 || fields[0] != "MAGO1" || fields[1] != session.receipt.nonce {
			if session.result != nil {
				return proof, session.result
			}

			return proof, errors.New("missing Recovery receipt")
		}

		proof.marker = fields[2]
		if strings.HasPrefix(proof.marker, "FAILED") {
			return proof, recoveryFailure(proof.marker, raw)
		}
	}

	if strings.Contains(text, "panic(cpu ") {
		match := rendezvousPanic.FindStringSubmatch(text)
		if match != nil {
			return proof, fmt.Errorf("guest kernel panic reported by CPU %s: rendezvous timeout at %s (%s of %s responses)", match[1], match[2], match[3], match[4])
		}

		return proof, errors.New("guest kernel panic")
	}

	for _, row := range acknowledgements.FindAllSubmatch(raw, -1) {
		if integer(row[2]) != integer(row[3]) || max(integer(row[1]), integer(row[2])) >= session.spec.CPUs {
			return proof, errors.New("wrong Hyper-V EOM writer")
		}
	}

	if !proof.reset && !proof.powerOff {
		return proof, fmt.Errorf("unconfirmed guest exit (%v)", status)
	}

	if session.phase == "ready" || session.phase == "verify" || session.phase == "confirm" {
		if !proof.powerOff || !proof.unmounted {
			return proof, errors.New("missing guest power off or APFS unmount")
		}

		if vm.action != "start" && !session.connected {
			return proof, errors.New("guest stopped before authentication")
		}
	}

	return proof, nil
}

func integer(text []byte) int {
	value, _ := strconv.Atoi(string(text))
	return value
}

func hexadecimal(text []byte) uint64 {
	value, _ := strconv.ParseUint(string(text), 16, 64)
	return value
}

func tailFile(path string, limit int64) []byte {
	file, err := os.Open(path)
	if err != nil {
		return nil
	}

	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return nil
	}

	data, _ := readAt(file, max(0, info.Size()-limit), min(limit, info.Size()))
	return data
}

func cpuProof(raw []byte, cpus int) bool {
	if cpus > 1 && !bytes.Contains(raw, fmt.Appendf(nil, "HTT: %d cores per package; %d logical cpus per package", cpus, cpus)) {
		return false
	}

	ids := map[int]bool{}

	for _, row := range controller.FindAllSubmatch(raw, -1) {
		index := integer(row[1])
		if index >= cpus {
			return false
		}

		ids[index] = true
	}

	for _, row := range secondary.FindAllSubmatch(raw, -1) {
		index := integer(row[1])
		if index == 0 || index >= cpus {
			return false
		}
	}

	return len(ids) == cpus
}

func displayMode(raw []byte, requested string) (bool, bool) {
	mode, supported := resolutions[requested]
	if !supported {
		return false, true
	}

	width := int(mode.width)
	height := int(mode.height)

	rows := console.FindAllSubmatch(raw, -1)
	if len(rows) > 0 {
		row := rows[len(rows)-1]
		good := integer(row[1]) == width && integer(row[2]) == height && integer(row[3]) == 32 && integer(row[4]) == 4*width
		return good, !good
	}

	if bytes.Contains(raw, []byte("OVM-GOP fallback")) {
		return false, true
	}

	if requested != graphicsDefault && !bytes.Contains(raw, []byte("OVM-GOP applied "+requested)) {
		return false, false
	}

	layout := screen.FindSubmatch(raw)
	region := bridge.FindSubmatch(raw)

	if layout != nil && (hexadecimal(layout[1]) == 0 || hexadecimal(layout[1])%4096 != 0 || hexadecimal(layout[2]) != uint64(width) || hexadecimal(layout[3]) != uint64(height) || hexadecimal(layout[4]) != uint64(4*width)) {
		return false, false
	}

	if region != nil {
		base := hexadecimal(region[1])
		ok := base != 0 && base%4096 == 0 && hexadecimal(region[2]) == uint64(4*width*height) && (layout == nil || base == hexadecimal(layout[1]))
		return ok, false
	}

	return layout != nil && bytes.Contains(raw, []byte("Initialized Hyper-V Synthetic")), false
}
