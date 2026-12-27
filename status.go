package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/ui"
)

type status struct {
	Config  config  `json:"config"`
	Phase   string  `json:"phase"`
	Running bool    `json:"running"`
	Active  *active `json:"active,omitempty"`
}

func (vm *machine) current() (*active, error) {
	lease, err := host.Lock(vm.lease)
	if err == nil {
		lease.Close()

		return nil, nil
	}

	if !errors.Is(err, host.ErrBusy) {
		return nil, err
	}

	var session active

	err = host.ReadJSON(vm.activePath(), &session)
	if err != nil {
		return nil, host.ErrBusy
	}

	if len(session.ID) != 24 || filepath.Base(session.ID) != session.ID {
		return nil, errors.New("invalid VM session")
	}

	return &session, nil
}

func (vm *machine) client(ctx context.Context) error {
	err := vm.load()
	if err != nil {
		return err
	}

	switch vm.action {
	case "password":
		password, err := vm.adminPassword()
		if err != nil {
			return err
		}

		_, err = fmt.Fprintln(os.Stdout, password)
		return err
	case "wait":
		return vm.wait(ctx)
	}

	session, err := vm.current()
	if err != nil {
		return err
	}

	if vm.action == "status" {
		state := status{Config: vm.spec, Phase: vm.state.Phase, Running: session != nil, Active: session}

		if vm.json {
			encoder := json.NewEncoder(os.Stdout)
			encoder.SetIndent("", "  ")

			return encoder.Encode(state)
		}

		fmt.Printf("%s  macOS Tahoe %s (%s)  %s\n", vm.dir, vm.spec.MacOS, vm.spec.Build, state.Phase)

		cpus := vm.spec.CPUs
		memory := vm.spec.Memory
		resolution := vm.spec.Resolution

		if session == nil {
			fmt.Println("Stopped")
		} else {
			cpus = session.CPUs
			memory = session.Memory
			resolution = session.Resolution

			fmt.Printf("Running  %s  %s  temporary=%t\n", session.Action, session.Mode, session.Temporary)

			if session.Audio != "" {
				fmt.Println("Audio  " + audioLabel(session.Audio))
			}

			if session.SharedGPU {
				fmt.Println("GPU  shared  " + gpuLabel(session.HostGPU))
			}

			for _, share := range session.Mounts {
				fmt.Println("VirtioFS ", share)
			}

			if session.Ready {
				fmt.Printf("SSH  %s@127.0.0.1:%d\n", vm.spec.User, session.Port)
			}
		}

		fmt.Printf("%d CPUs  %d GiB RAM  %d GiB disk  %s\n", cpus, memory, vm.spec.Disk, resolution)

		return nil
	}

	if session == nil {
		if vm.action == "stop" {
			ui.Log.Infoln("Already stopped")

			return nil
		}

		return errors.New("machine is stopped")
	}

	if vm.action == "ssh" {
		if !session.Ready || session.Action != "start" {
			return errors.New("SSH is not ready, use mago wait")
		}

		vm.live = *session

		return vm.interactiveSSH(ctx)
	}

	deadline, cancel := context.WithTimeout(ctx, vm.timeout)
	defer cancel()

	if vm.action == "stop" {
		suffix := ".stop"

		if vm.force {
			suffix = ".force"
		}

		path := filepath.Join(vm.private, session.ID+suffix)

		err = host.WriteFile(path, nil)
		if err != nil {
			return err
		}

		ui.Log.Stepln("Waiting for shutdown")

		defer ui.Heartbeat("Waiting for shutdown")()
	}

	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()

	for {
		current, err := vm.current()
		if err != nil && !errors.Is(err, host.ErrBusy) {
			return err
		}

		if err == nil && (current == nil || current.ID != session.ID) {
			if !vm.force && session.Action == "start" && session.Port != 0 {
				completed, err := os.ReadFile(filepath.Join(vm.private, "last-shutdown"))
				if err != nil || string(completed) != session.ID {
					return errors.New("supervisor exited without a confirmed clean shutdown")
				}
			}

			ui.Log.Successln("Stopped")

			return nil
		}

		select {
		case <-ticker.C:
		case <-deadline.Done():
			return fmt.Errorf("%s: %w", vm.action, deadline.Err())
		}
	}
}

// A caller may launch wait concurrently with start. Once a session
// appears, never silently switch to a different boot of the same disk.
func (vm *machine) wait(ctx context.Context) error {
	deadline, cancel := context.WithTimeout(ctx, vm.timeout)
	defer cancel()

	defer ui.Heartbeat("Waiting for the VM to be ready")()

	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()

	for {
		current, err := vm.current()
		if err != nil && !errors.Is(err, host.ErrBusy) {
			return err
		}

		if err == nil && vm.live.ID != "" && (current == nil || current.ID != vm.live.ID) {
			return errors.New("VM stopped before becoming ready")
		}

		if current != nil {
			if current.Action != "start" {
				return fmt.Errorf("machine is busy with %s", current.Action)
			}

			vm.live = *current

			if current.Ready {
				client, err := vm.connect(deadline, false)
				if err == nil {
					client.Close()

					ui.Log.Successln("SSH ready")

					return nil
				}

				ui.Debug("SSH check: %v", err)
			}
		}

		select {
		case <-ticker.C:
		case <-deadline.Done():
			return fmt.Errorf("wait: %w", deadline.Err())
		}
	}
}

func loopbackPort(preferred int) (int, error) {
	if preferred < 1024 || preferred > 65535 {
		preferred = 0
	}

	listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", preferred))
	if err != nil && preferred != 0 {
		return loopbackPort(0)
	}

	if err != nil {
		return 0, err
	}

	defer listener.Close()

	return listener.Addr().(*net.TCPAddr).Port, nil
}

func audioLabel(mode string) string {
	if mode == "host" {
		return "host playback with silent fallback"
	}

	return "silent"
}
