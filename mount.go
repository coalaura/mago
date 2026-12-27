package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/ui"
)

const (
	gpuSlot           = 31
	maxMountArgSize   = len(" ro 'mago-'") + 24
	maxTargetArgSize  = len(" '/Volumes/mago-'") + 24
	mountAccessDenied = exitCode(77)
)

type mount struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Writable bool   `json:"writable"`
}

type mountGroup struct {
	specs    []string
	writable bool
}

// Names are also used as case-insensitive guest path components and device tags.
var mountName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,23}$`)

func (share mount) tag() string {
	return "mago-" + share.Name
}

func (share mount) target() string {
	return "/Volumes/" + share.tag()
}

func (share mount) String() string {
	mode := "read-only"

	if share.Writable {
		mode = "read-write"
	}

	return share.Path + " -> " + share.target() + " (" + mode + ")"
}

func (vm *machine) prepareMounts() error {
	base, err := filepath.EvalSymlinks(vm.dir)
	if err != nil {
		return err
	}

	cache, err := filepath.Abs(vm.cache)
	if err != nil {
		return err
	}

	resolved, err := filepath.EvalSymlinks(cache)
	if err == nil {
		cache = resolved
	} else if !os.IsNotExist(err) {
		return err
	}

	for index := range vm.mounts {
		share := &vm.mounts[index]

		path, err := mountDirectory(share.Path)
		if err != nil {
			return fmt.Errorf("mount %s: %w", share.Name, err)
		}

		if overlap(base, path) || overlap(cache, path) {
			return fmt.Errorf("mount %s overlaps the VM or download cache", share.Name)
		}

		for _, other := range vm.mounts[:index] {
			if overlap(other.Path, path) {
				return fmt.Errorf("mounts %s and %s overlap", share.Name, other.Name)
			}
		}

		share.Path = path
	}

	// Fail before launching a VM if we can't authorize the guest mount.
	vm.password, err = vm.adminPassword()
	if err != nil {
		return fmt.Errorf("mounts require the guest admin password (use --password-stdin): %w", err)
	}

	return nil
}

func (vm *machine) mountGuest(ctx context.Context, client *ssh.Client) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	// Only validated tags and modes cross SSH. The host path stays with OpenVMM.
	var command strings.Builder

	prefix := "sudo -k -S -p '' -- /bin/sh -c "
	script := quote(string(asset("guest/mount.sh")))

	command.Grow(len(prefix) + len(script) + len(" mago") + len(vm.mounts)*maxMountArgSize)

	command.WriteString(prefix)
	command.WriteString(script)
	command.WriteString(" mago")

	for _, share := range vm.mounts {
		if share.Writable {
			command.WriteString(" rw ")
		} else {
			command.WriteString(" ro ")
		}

		command.WriteString(quote(share.tag()))
	}

	err := remote(ctx, client, command.String(), strings.NewReader(vm.password+"\n"), io.Discard, ui.Progress)
	if err != nil {
		return fmt.Errorf("VirtioFS setup failed (%v)", err)
	}

	return vm.checkMountAccess(ctx, client)
}

// Check each share as the SSH user who will run the job, without sudo or its stdin.
func (vm *machine) checkMountAccess(ctx context.Context, client *ssh.Client) error {
	var command strings.Builder

	prefix := "/bin/sh -c "
	script := quote(string(asset("guest/mount-check.sh")))

	command.Grow(len(prefix) + len(script) + len(" mago") + len(vm.mounts)*maxTargetArgSize)

	command.WriteString(prefix)
	command.WriteString(script)
	command.WriteString(" mago")

	for _, share := range vm.mounts {
		command.WriteByte(' ')
		command.WriteString(quote(share.target()))
	}

	err := remote(ctx, client, command.String(), nil, io.Discard, ui.Progress)
	if errors.Is(err, mountAccessDenied) {
		return errors.New("VirtioFS mounted but macOS denied directory access over SSH. Check Network Volumes access or use mago run with --source and --artifacts")
	}

	if err != nil {
		return fmt.Errorf("VirtioFS access check failed for %s (%v)", vm.spec.User, err)
	}

	return nil
}

func parseMounts(readOnly, readWrite []string) ([]mount, error) {
	count := len(readOnly) + len(readWrite)
	if count == 0 {
		return nil, nil
	}

	// Leave device zero free and use function zero of a distinct device per port.
	if count > maxShares {
		return nil, fmt.Errorf("at most %d VirtioFS shares per boot", maxShares)
	}

	mounts := make([]mount, 0, count)

	groups := []mountGroup{
		{specs: readOnly},
		{specs: readWrite, writable: true},
	}

	for _, group := range groups {
		for _, spec := range group.specs {
			name, path, ok := strings.Cut(spec, "=")
			if !ok || path == "" || !mountName.MatchString(name) {
				return nil, errors.New("expected NAME=DIR with a name matching " + mountName.String())
			}

			for _, other := range mounts {
				if name == other.Name {
					return nil, fmt.Errorf("duplicate mount name %q", name)
				}
			}

			mounts = append(mounts, mount{Name: name, Path: path, Writable: group.writable})
		}
	}

	return mounts, nil
}

func mountDirectory(dir string) (string, error) {
	path, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}

	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}

	// OpenVMM splits the host path from its options at the first comma.
	if !utf8.ValidString(path) || strings.Contains(path, ",") || strings.IndexFunc(path, unicode.IsControl) != -1 {
		return "", errors.New("mount paths must be UTF-8 without commas or control characters")
	}

	if filepath.Dir(path) == path || strings.HasPrefix(filepath.VolumeName(path), `\\`) {
		return "", errors.New("choose a local directory below the filesystem root")
	}

	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}

	if !info.IsDir() {
		return "", fmt.Errorf("%q is not a directory", path)
	}

	for current := path; current != filepath.Dir(current); current = filepath.Dir(current) {
		if isVMDirectory(current) {
			return "", errors.New("cannot share a VM or its private files")
		}
	}

	if host.Exists(filepath.Join(path, ".mago")) {
		return "", errors.New("choose a directory without a .mago folder")
	}

	return path, nil
}

// Probe the same root and ports without exporting any host directories.
func attachPorts(args []string, count int, gpuMode, audio string) []string {
	if count == 0 && gpuMode == "" && audio == "" {
		return args
	}

	// OpenVMM enables legacy CF8/CFC access for segment 0 buses 0..255.
	// Keep the real PCIe devices off HyperVPCIRoot's synthetic bus 0.
	root := fmt.Sprintf("mago,start_bus=%d,end_bus=%d", mountBus, mountBus+maxShares)

	if gpuMode != "" {
		// Leave a 1 GiB aligned aperture for BAR 2 and space for 32-bit
		// registers, doorbells and the other ports. ECAM stays below 4 GiB.
		root += ",low_mmio_base=0x80000000,low_mmio=1536M,high_mmio=2G"
	}

	args = append(args, "--pcie-root-complex", root, "--pcie-ecam-below-4gb")

	if gpuMode != "" {
		args = append(args, "--pcie-root-port", fmt.Sprintf("mago:gpu,addr=%d", gpuSlot), "--ovm-gpu", gpuMode)
	}

	if audio != "" {
		audioSlot := gpuSlot

		if gpuMode != "" {
			audioSlot--
		}

		args = append(args, "--pcie-root-port", fmt.Sprintf("mago:audio,addr=%d", audioSlot), "--ovm-audio", audio)
	}

	for index := range count {
		args = append(args, "--pcie-root-port", fmt.Sprintf("mago:fs%d,addr=%d", index, index+1))
	}

	return args
}

// The default bus differs between hosts. Use standard PCIe on both so the
// guest can discover these devices without a Hyper-V virtual PCI driver.
func attachDevices(args []string, mounts []mount, gpuMode, audio string) []string {
	args = attachPorts(args, len(mounts), gpuMode, audio)

	for index, share := range mounts {
		port := fmt.Sprintf("fs%d", index)
		access := ""

		if !share.Writable {
			access = ",ro"
		}

		device := "pcie_port=" + port + ":" + share.tag() + "," + share.Path + ",uid=501,gid=20" + access
		args = append(args, "--virtio-fs", device)
	}

	return args
}

func isVMDirectory(dir string) bool {
	if strings.EqualFold(filepath.Base(dir), ".mago") || host.Exists(filepath.Join(dir, "mago.json")) {
		return true
	}

	return host.Exists(filepath.Join(dir, "machine.json")) && host.Exists(filepath.Join(dir, "tahoe.img"))
}

func overlap(first, second string) bool {
	return inside(first, second) || inside(second, first)
}
