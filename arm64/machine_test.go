package arm64

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/coalaura/mago/internal/host"
)

func TestRestoreMachineLifetime(t *testing.T) {
	t.Chdir(t.TempDir())

	machine, err := openRestoreMachine()
	if err != nil {
		t.Fatal(err)
	}

	defer machine.Close()

	other, err := openRestoreMachine()
	if !errors.Is(err, host.ErrBusy) {
		if other != nil {
			other.Close()
		}

		t.Fatalf("duplicate writer: %v", err)
	}

	read := func(name string) []byte {
		t.Helper()

		raw, err := os.ReadFile(filepath.Join(machine.dir, name))
		if err != nil {
			t.Fatal(err)
		}

		return raw
	}

	ecid := read("ecid")
	keys := read("device.keys")

	if len(ecid) != 17 || len(keys) != 96 {
		t.Fatal("missing persistent identity")
	}

	aux := filepath.Join(machine.dir, "aux.img")

	disk, err := os.OpenFile(aux, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}

	_, err = disk.WriteAt([]byte("aux"), 10<<20)
	disk.Close()

	if err != nil {
		t.Fatal(err)
	}

	machine.Close()

	machine, err = openRestoreMachine()
	if err != nil {
		t.Fatal(err)
	}

	defer machine.Close()

	if !bytes.Equal(ecid, read("ecid")) || !bytes.Equal(keys, read("device.keys")) {
		t.Fatal("identity changed")
	}

	disk, err = os.Open(aux)
	if err != nil {
		t.Fatal(err)
	}

	var data [3]byte

	_, err = disk.ReadAt(data[:], 10<<20)
	disk.Close()

	if err != nil || string(data[:]) != "aux" {
		t.Fatal("lost AUX data", err)
	}

	machine.Close()

	err = os.Rename(aux, aux+".original")
	if err != nil {
		t.Fatal(err)
	}

	other, err = openRestoreMachine()
	if err == nil {
		other.Close()

		t.Fatal("replaced missing AUX")
	}

	disk, err = os.OpenFile(aux, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}

	err = host.MarkSparse(disk)
	if err == nil {
		err = disk.Truncate(32 << 20)
	}

	disk.Close()

	if err != nil {
		t.Fatal(err)
	}

	other, err = openRestoreMachine()
	if err == nil {
		other.Close()

		t.Fatal("accepted substituted AUX")
	}
}

func TestRestoreMachineRejectsUnownedDirectory(t *testing.T) {
	t.Chdir(t.TempDir())

	dir := filepath.Join(firmwareDir(), "restore")

	err := os.MkdirAll(dir, 0700)
	if err != nil {
		t.Fatal(err)
	}

	machine, err := openRestoreMachine()
	if err == nil {
		machine.Close()

		t.Fatal("adopted existing directory")
	}

	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("changed pre-existing directory", err)
	}
}

func TestBootExistingInstallation(t *testing.T) {
	t.Chdir(t.TempDir())

	missing := "install-0011223344556677"
	invalid := []string{"", "restore", "../" + missing, "install-001122334455667g", missing}

	for _, name := range invalid {
		machine, err := openInstalledMachine(name)
		if err == nil {
			machine.Close()

			t.Fatalf("accepted %q", name)
		}
	}

	_, err := os.Lstat(filepath.Join(firmwareDir(), missing))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("boot created a missing installation", err)
	}

	machine, err := openARMDisks(true)
	if err != nil {
		t.Fatal(err)
	}

	defer machine.Close()

	name := filepath.Base(machine.dir)

	other, err := openInstalledMachine(name)
	if !errors.Is(err, host.ErrBusy) {
		if other != nil {
			other.Close()
		}

		t.Fatalf("concurrent boot: %v", err)
	}

	machine.Close()

	existing, err := openInstalledMachine(name)
	if err != nil {
		t.Fatal(err)
	}

	existing.Close()

	if existing.dir != machine.dir {
		t.Fatal("boot selected another installation")
	}

	err = os.Remove(filepath.Join(machine.dir, "device.keys"))
	if err != nil {
		t.Fatal(err)
	}

	existing, err = openInstalledMachine(name)
	if err == nil {
		existing.Close()

		t.Fatal("accepted missing identity")
	}
}
