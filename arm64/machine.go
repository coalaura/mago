package arm64

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/coalaura/mago/internal/host"
)

const restoreKeySize = 96

// Keep the writable restore machine separate from both --firmware (a
// read-only probe) and the shared, disposable IPSW component cache.
type restoreMachine struct {
	dir   string
	files []*os.File
}

type restoreDisk struct {
	name string
	size int64
}

var restoreDisks = [...]restoreDisk{
	{"aux.img", 32 << 20},
	{"root.img", 64 << 30},
}

func (machine *restoreMachine) Close() {
	// Release the machine lock only after closing all pinned images.
	for _, file := range slices.Backward(machine.files) {
		file.Close()
	}

	machine.files = nil
}

func (machine *restoreMachine) prepare(createMissing bool) error {
	info, err := os.Lstat(machine.dir)

	switch {
	case createMissing && errors.Is(err, os.ErrNotExist):
		err = createRestoreMachine(machine.dir)
		if err != nil {
			return err
		}
	case err != nil:
		return err
	case !info.IsDir():
		return errors.New("expected a private directory")
	}

	manifest := filepath.Join(machine.dir, "disks.json")

	info, err = os.Lstat(manifest)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return errors.New("missing or invalid disk manifest")
	}

	tokens := make(map[string]string, len(restoreDisks))

	err = host.ReadJSON(manifest, &tokens)
	if err != nil {
		return err
	}

	if len(tokens) != len(restoreDisks) {
		return errors.New("unexpected restore disk set")
	}

	identity := map[string]int64{
		"ecid":        17,
		"device.keys": restoreKeySize,
	}

	for name, size := range identity {
		_, err = validateRestoreFile(machine.dir, name, size)
		if err != nil {
			return err
		}
	}

	for _, disk := range restoreDisks {
		path, err := validateRestoreFile(machine.dir, disk.name, disk.size)
		if err != nil {
			return err
		}

		file, token, err := host.PinImage(path, false)
		if err != nil {
			return err
		}

		machine.files = append(machine.files, file)

		if token != tokens[disk.name] {
			return fmt.Errorf("refusing to write to a replaced %s", disk.name)
		}
	}

	return nil
}

func (disk restoreDisk) create(dir string) (string, error) {
	path := filepath.Join(dir, disk.name)

	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return "", err
	}

	err = host.MarkSparse(file)
	if err == nil {
		err = file.Truncate(disk.size)
	}

	err = errors.Join(err, file.Close())
	if err != nil {
		return "", err
	}

	pinned, token, err := host.PinImage(path, false)
	if err != nil {
		return "", err
	}

	pinned.Close()

	return token, nil
}

func openRestoreMachine() (*restoreMachine, error) {
	return openARMDisks(false)
}

// Every StartRestore targets a new machine. Even if a previous attempt
// stopped halfway, never issue a second erase against the same disks.
func openARMDisks(install bool) (*restoreMachine, error) {
	if install {
		return openMachine("install-"+host.RandomHex(8), true)
	}

	return openMachine("restore", false)
}

// Accept only an installation identifier printed by --install. A boot
// must never create a machine or fall back to the disposable probe disks.
func openInstalledMachine(name string) (*restoreMachine, error) {
	id, ok := strings.CutPrefix(name, "install-")
	if !ok || len(id) != 16 {
		return nil, errors.New("--boot requires the install-<16 hex digits> name printed by --install")
	}

	var decoded [8]byte

	_, err := hex.Decode(decoded[:], []byte(id))
	if err != nil {
		return nil, fmt.Errorf("invalid ARM64 installation name %q", name)
	}

	return openMachine(name, false)
}

func openMachine(name string, fresh bool) (*restoreMachine, error) {
	dir := firmwareDir()
	parents := [...]string{".mago", dir}

	for _, path := range parents {
		err := os.Mkdir(path, 0700)
		if err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}

		info, err := os.Lstat(path)
		if err != nil || !info.IsDir() {
			return nil, fmt.Errorf("expected a local directory at %s", path)
		}
	}

	guard, err := host.Lock(filepath.Join(dir, "restore.lock"))
	if err != nil {
		return nil, fmt.Errorf("locking ARM64 restore machine: %w", err)
	}

	machine := &restoreMachine{
		dir:   filepath.Join(dir, name),
		files: make([]*os.File, 1, len(restoreDisks)+1),
	}

	machine.files[0] = guard

	if fresh {
		err = createRestoreMachine(machine.dir)
		if err != nil {
			machine.Close()

			return nil, err
		}
	}

	err = machine.prepare(name == "restore")
	if err != nil {
		machine.Close()

		return nil, fmt.Errorf("restore machine %s: %w", machine.dir, err)
	}

	return machine, nil
}

// Publish the complete machine atomically. Never recreate a missing member
// or adopt an unrelated image in a pre-existing directory.
func createRestoreMachine(dir string) error {
	stage, err := os.MkdirTemp(filepath.Dir(dir), ".restore-*")
	if err != nil {
		return err
	}

	defer os.RemoveAll(stage)

	err = host.SecureDir(stage)
	if err != nil {
		return err
	}

	err = host.WriteFile(filepath.Join(stage, "ecid"), []byte(host.RandomHex(8)+"\n"))
	if err != nil {
		return err
	}

	var keys [restoreKeySize]byte

	rand.Read(keys[:])

	err = host.WriteFile(filepath.Join(stage, "device.keys"), keys[:])
	if err != nil {
		return err
	}

	tokens := make(map[string]string, len(restoreDisks))

	for _, disk := range restoreDisks {
		token, err := disk.create(stage)
		if err != nil {
			return err
		}

		tokens[disk.name] = token
	}

	err = host.SaveJSON(filepath.Join(stage, "disks.json"), tokens)
	if err != nil {
		return err
	}

	return os.Rename(stage, dir)
}

func validateRestoreFile(dir, name string, size int64) (string, error) {
	path := filepath.Join(dir, name)

	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return "", fmt.Errorf("missing or invalid %s", name)
	}

	return path, nil
}
