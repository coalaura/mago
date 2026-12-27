package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/ui"
)

type evidence struct {
	reset, powerOff, unmounted, verified, hardware, lastInstaller, display bool
	marker                                                                 string
}

type engine struct {
	cmd      *exec.Cmd
	input    io.WriteCloser
	login    io.Writer
	finished chan error
	cleanup  func()
}

func (child *engine) close() {
	child.input.Close()
	child.cleanup()
}

func (child *engine) kill() {
	child.cmd.Process.Kill()
	<-child.finished
}

func (vm *machine) boot(ctx context.Context, hard <-chan struct{}, phase string) (evidence, error) {
	var proof evidence

	if ctx.Err() != nil {
		return proof, ctx.Err()
	}

	isRecovery := phase == "recovery" || phase == "configure"

	mode := vm.mode
	spec := vm.spec

	if phase != "ready" && mode != "watch" {
		mode = "windowless"
	}

	if isRecovery || phase == "install" {
		spec.CPUs = 2
		spec.Memory = 8
		spec.Resolution = graphicsDefault
	}

	vm.live.Mode = mode
	vm.live.Phase = phase
	vm.live.Ready = false
	vm.live.SharedGPU = false
	vm.live.HostGPU = ""
	vm.live.CPUs = spec.CPUs
	vm.live.Memory = spec.Memory
	vm.live.Resolution = spec.Resolution

	if mode == "vnc" {
		vm.live.Resolution = graphicsDefault
	}

	if mode == "headless" {
		vm.live.Resolution = ""
	}

	vm.live.Port = 0

	var err error

	if !isRecovery && phase != "install" {
		port := vm.state.Port
		if port == 0 {
			port = 2222
		}

		vm.live.Port, err = loopbackPort(port)
		if err != nil {
			return proof, err
		}

		vm.state.Port = vm.live.Port

		if vm.action == "start" || phase == "confirm" {
			err = vm.sshConfig()
			if err != nil {
				return proof, err
			}
		}
	}

	if mode == "vnc" {
		vm.live.VNC, err = loopbackPort(15900)
		if err != nil {
			return proof, err
		}

		if vm.live.VNC == vm.live.Port {
			return proof, errors.New("SSH and VNC port collision")
		}

		ui.Log.Subln(fmt.Sprintf("VNC on 127.0.0.1:%d", vm.live.VNC))
	}

	vm.work = filepath.Join(vm.private, "logs", time.Now().Format("20060102-150405")+"-"+phase+"-"+vm.live.ID[:6])
	work := vm.work

	err = os.MkdirAll(filepath.Dir(work), 0700)
	if err != nil {
		return proof, err
	}

	err = os.Mkdir(work, 0700)
	if err != nil {
		return proof, err
	}

	ui.Debug("Logs in %s", work)

	err = vm.publish()
	if err != nil {
		return proof, err
	}

	defer func() {
		images := []string{
			"probe.img",
			"probe/probe.img",
			"gpu-probe/probe.img",
			"MSVM.fd",
			"tools.img",
			"recovery.img",
			"package.img",
			"package.vmdk",
			"stage.img",
		}

		for _, name := range images {
			os.Remove(filepath.Join(work, name))
		}
	}()

	fw := filepath.Join(work, "MSVM.fd")

	err = host.WriteFile(fw, asset("MSVM.fd"))
	if err != nil {
		return proof, err
	}

	ui.Log.Subln("Checking virtual hardware")

	var shares []mount

	policy := "off"
	audio := ""

	if phase == "ready" {
		shares = vm.mounts
		policy = vm.gpu
		audio = vm.audio
	}

	ports := len(shares)

	if audio != "" {
		ports++
	}

	probe := func(ctx context.Context, path string, shared bool) (string, error) {
		resolution := ""

		if shared {
			resolution = spec.Resolution
		}

		return vm.probe(ctx, path, fw, spec, mode, len(shares), resolution, audio)
	}

	vendor, gpu, err := chooseGraphics(ctx, policy, work, ports, graphicsHost, probe)
	if err != nil {
		return proof, fmt.Errorf("firmware probe: %w (see %s)", err, work)
	}

	vm.live.Audio = audio
	vm.live.SharedGPU = gpu.enabled
	vm.live.HostGPU = gpu.name

	gpuMode := ""

	if gpu.enabled {
		gpuMode = spec.Resolution

		if !vm.temporary {
			ui.Log.Subln("Reims can install its Metal bundle and helper on the guest disk")
		}
	}

	ui.Debug("Firmware verified %s with %d virtual processors", vendor, spec.CPUs)

	if len(shares) != 0 {
		ui.Log.Subf("Verified VirtioFS PCIe layout on buses %d-%d\n", mountBus, mountBus+maxShares)
	}

	if audio != "" {
		ui.Log.Subln("VirtIO Sound  " + audioLabel(audio))
	}

	profile := firmware{vendor: vendor, mode: mode, recovery: isRecovery, pcie: ports != 0, gpu: gpu}

	err = stageEFI(ctx, work, spec, profile)
	if err != nil {
		return proof, err
	}

	pin, ident, err := host.PinImage(vm.diskPath, vm.temporary)
	if err != nil {
		return proof, err
	}

	defer pin.Close()

	stat, err := os.Lstat(vm.diskPath)
	if err != nil || !stat.Mode().IsRegular() || stat.Size() != int64(spec.Disk)*gib || ident != spec.FileID {
		return proof, errors.New("VM disk identity or size changed")
	}

	disk, err := os.Open(vm.diskPath)
	if err != nil {
		return proof, err
	}

	store, err := storeID(disk, spec.Guard)
	disk.Close()

	if err != nil {
		return proof, err
	}

	if (store == "") != (phase == "recovery" && vm.state.Volume == "") {
		return proof, errors.New("disk layout differs from the installation checkpoint, refusing to format or guess")
	}

	var job receipt

	if isRecovery {
		job, err = vm.recoveryTools(ctx, store)
		if err != nil {
			return proof, err
		}
	}

	if ctx.Err() != nil {
		return proof, ctx.Err()
	}

	args := bootArguments(fw, spec, mode, vm.live.VNC)
	args = attach(args, vm.diskPath, vm.temporary, vm.live.Port, phase)
	args = attachDevices(args, shares, gpuMode, audio)

	login := vm.autoLogin && vm.action == "start" && phase == "ready" && mode == "native"
	if login {
		args = append(args, "--ovm-login")
	}

	ui.Log.Subln("Booting macOS")

	child, err := startEngine(work, args, vm.temporary)
	if err != nil {
		return proof, err
	}

	defer child.close()

	if login {
		// Only this child reserved its stdin for the one-shot credential.
		child.login = child.input
		ui.Log.Subln("View only during auto-login. Press Esc in the window for manual control")
	}

	proof, err = vm.monitor(ctx, hard, child, phase, job, spec)

	var status exitCode

	if err != nil && !errors.As(err, &status) {
		return proof, fmt.Errorf("%w (logs in %s)", err, work)
	}

	return proof, err
}

func (vm *machine) probe(ctx context.Context, path, fw string, spec config, mode string, shares int, gpuMode, audio string) (string, error) {
	err := os.Mkdir(path, 0700)
	if err != nil {
		return "", err
	}

	if mode != "headless" {
		mode = "windowless"
	}

	defer ui.Heartbeat("Checking virtual hardware")()

	err = stageEFI(ctx, path, spec, firmware{mode: mode})
	if err != nil {
		return "", err
	}

	args := attachPorts(bootArguments(fw, spec, mode, 0), shares, gpuMode, audio)

	child, err := startEngine(path, args, true)
	if err != nil {
		return "", err
	}

	defer child.close()

	select {
	case err = <-child.finished:
		if err != nil {
			return "", err
		}
	case <-ctx.Done():
		child.kill()

		return "", ctx.Err()
	case <-time.After(180 * time.Second):
		child.kill()

		return "", errors.New("firmware probe timeout")
	}

	raw, err := os.ReadFile(filepath.Join(path, "serial.log"))
	if err != nil {
		return "", err
	}

	return validateProbe(raw, spec.CPUs, mode == "headless", shares != 0 || audio != "" || gpuMode != "")
}

func bootArguments(fw string, spec config, mode string, vnc int) []string {
	cpus := strconv.Itoa(spec.CPUs)

	args := []string{
		"--single-process",
		"--uefi",
		"firmware=" + fw + ",console=com1,disable_frontpage,default_boot_always_attempt",
		"--com1",
		"file=serial.log",
		"--memory",
		strconv.Itoa(spec.Memory) + "G",
		"--processors",
		cpus,
		"--vps-per-socket",
		cpus,
		"--smt",
		"off",
		"--guest-shutdown-action",
		"exit:0",
		"--guest-crash-action",
		"exit:2",
		"--guest-reset-action",
		"exit:3",
	}

	switch mode {
	case "watch":
		args = append(args, "--gfx", "--ovm-window", "--ovm-watch")
	case "native":
		args = append(args, "--gfx", "--ovm-window")
	case "vnc":
		args = append(args, "--gfx", "--vnc-listen", "127.0.0.1", "--vnc-port", strconv.Itoa(vnc), "--ovm-monitor")
	case "windowless":
		args = append(args, "--gfx", "--ovm-windowless")
	}

	return append(args, "--disk", "memdiff:file:probe.img")
}

func attach(args []string, image string, temporary bool, port int, phase string) []string {
	disk := "file:" + image

	if temporary {
		disk = "memdiff:" + disk
	}

	network := "consomme"

	if port > 0 {
		network += fmt.Sprintf(":hostfwd=tcp:127.0.0.1:%d-:22", port)
	}

	args = append(args, "--disk", disk, "--net", network)

	if phase == "recovery" || phase == "configure" {
		args = append(args, "--disk", "file:tools.img", "--disk", "memdiff:file:recovery.img")
	}

	if phase == "recovery" {
		args = append(args, "--disk", "file:package.vmdk,ro", "--disk", "file:stage.img")
	}

	return args
}

func startEngine(path string, args []string, temporary bool) (*engine, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}

	output, err := os.OpenFile(filepath.Join(path, "openvmm.log"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}

	defer output.Close()

	cmd := exec.Command(self, args...)
	cmd.Dir = path
	cmd.Stderr = output
	cmd.Stdout = output

	for _, value := range os.Environ() {
		name, _, _ := strings.Cut(value, "=")

		switch strings.ToUpper(name) {
		case "MAGO_VMM_PROCESS", "MAGO_TEMPORARY", "X86_64_OPENVMM_UEFI_FIRMWARE", "RUST_LOG":
			continue
		}

		cmd.Env = append(cmd.Env, value)
	}

	cmd.Env = append(cmd.Env, "MAGO_VMM_PROCESS=1")

	if temporary {
		cmd.Env = append(cmd.Env, "MAGO_TEMPORARY=1")
	}

	host.PrepareChild(cmd)

	input, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}

	err = cmd.Start()
	if err != nil {
		input.Close()

		return nil, err
	}

	cleanup, err := host.BindChild(cmd)
	if err != nil {
		input.Close()
		cmd.Process.Kill()
		cmd.Wait()

		return nil, err
	}

	child := &engine{cmd: cmd, input: input, finished: make(chan error, 1), cleanup: cleanup}

	go func() {
		child.finished <- cmd.Wait()
	}()

	return child, nil
}
