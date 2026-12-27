package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/coalaura/mago/internal/host"
)

const testInstallerSize = 6*gib + 513

func TestInstallerDisks(t *testing.T) {
	work := t.TempDir()
	path := filepath.Join(t.TempDir(), "Install Assistant Ω.pkg")

	packageID := host.UUID()
	stageID := host.UUID()

	// No reads or copies of the package are needed to lay out the disk.
	err := installerDisks(t.Context(), work, path, testInstallerSize, packageID, stageID)
	if err != nil {
		t.Fatal(err)
	}

	read := func(name string, offset, length int64) []byte {
		t.Helper()

		file, err := os.Open(filepath.Join(work, name))
		if err != nil {
			t.Fatal(err)
		}

		defer file.Close()

		data, err := readAt(file, offset, length)
		if err != nil {
			t.Fatal(err)
		}

		return data
	}

	boot := read("package.img", partitionStart, 512)
	first := partitionStart + 512*(32+2*int64(little.Uint32(boot[36:])))
	root := read("package.img", first, block)
	start := checkInstallerEntries(t, root, first)

	info, err := os.Stat(filepath.Join(work, "package.img"))
	if err != nil {
		t.Fatal(err)
	}

	descriptor, err := os.ReadFile(filepath.Join(work, "package.vmdk"))
	if err != nil {
		t.Fatal(err)
	}

	end := (start + testInstallerSize + 511) / 512

	want := fmt.Appendf(nil, `RDONLY %d FLAT "package.img" 0
RDONLY %d FLAT "%s" 0
RDONLY %d FLAT "package.img" %d
`, start/512, (testInstallerSize+511)/512, path, info.Size()/512-end, end)

	if !bytes.HasSuffix(descriptor, want) || string(read("package.img", info.Size()-512, 8)) != "EFI PART" {
		t.Fatalf("invalid descriptor or backup GPT: %s", descriptor)
	}

	if !bytes.Equal(read("package.img", 1024+16, 16), guid(packageID)) {
		t.Fatal("package partition identity mismatch")
	}

	entry := read("stage.img", 1024, 48)
	length := (little.Uint64(entry[40:]) - little.Uint64(entry[32:]) + 1) * 512

	if !bytes.Equal(entry[:16], guid(hfsType)) || !bytes.Equal(entry[16:32], guid(stageID)) || length != uint64(stageSize(testInstallerSize)) {
		t.Fatalf("invalid scratch GPT entry: %x", entry)
	}
}

func TestPackageDiskRejectsUnsafeInput(t *testing.T) {
	paths := []string{"name\nrow", "name\rrow", "quoted\"path", "bad\xffpath", "bad\xff/../valid.pkg"}

	for _, path := range paths {
		err := packageDisk(t.Context(), t.TempDir(), path, 1, host.UUID())
		if err == nil {
			t.Fatalf("accepted %q", path)
		}
	}

	sizes := []int64{-1, 0, 32*gib + 1}

	for _, size := range sizes {
		err := packageDisk(t.Context(), t.TempDir(), "package.pkg", size, host.UUID())
		if err == nil {
			t.Fatalf("accepted size %d", size)
		}
	}
}

func TestInstallerAttachments(t *testing.T) {
	phases := []string{"recovery", "install", "configure", "verify", "confirm", "ready"}
	disks := []string{"file:package.vmdk,ro", "file:stage.img"}

	for _, phase := range phases {
		args := attach(nil, "disk.img", false, 0, phase)

		for _, disk := range disks {
			if slices.Contains(args, disk) != (phase == "recovery") {
				t.Fatalf("unexpected %s disks: %v", phase, args)
			}
		}
	}
}

// Decode the on-disk FAT entries independently of the writer.
func checkInstallerEntries(t *testing.T, root []byte, first int64) int64 {
	t.Helper()

	var (
		files int
		start int64
	)

	for pos := 0; pos < len(root) && root[pos] != 0; pos += 32 {
		row := root[pos : pos+32]
		if row[11] == 8 || row[11] == 15 {
			continue
		}

		cluster := int64(little.Uint16(row[20:]))<<16 | int64(little.Uint16(row[26:]))
		offset := first + (cluster-2)*block

		if files == 0 {
			start = offset
		}

		name := fmt.Sprintf("PKG%02d   BIN", files)
		part := int64(files) * 3 * gib
		size := min(3*gib, testInstallerSize-part)

		if string(row[:11]) != name || row[11] != 32 || offset != start+part || int64(little.Uint32(row[28:])) != size {
			t.Fatalf("bad entry %d at %d: %x", files, offset, row)
		}

		files++
	}

	if files != 3 || start < first+block {
		t.Fatalf("unexpected installer layout at %d (%d files)", start, files)
	}

	return start
}
