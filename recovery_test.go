package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-filesystems/hfsplus"
	"howett.net/plist"
)

func writeRecoveryVersion(t *testing.T, volume *hfsplus.Volume, version, build string) {
	t.Helper()

	data, err := plist.Marshal(dict{"ProductVersion": version, "ProductBuildVersion": build}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}

	err = volume.WriteFile(versionPath, data, 0644)
	if err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryVolume(t *testing.T) {
	dir := t.TempDir()
	raw := filepath.Join(dir, "test.hfs")

	volume, err := hfsplus.Format(raw, 16<<20, hfsplus.FormatConfig{Label: "Test"})
	if err != nil {
		t.Fatal(err)
	}

	directories := []string{"/System", "/System/Library", "/System/Library/CoreServices", daemonDir}

	for _, name := range directories {
		err = volume.MkDir(name, 0755)
		if err != nil {
			t.Fatal(err)
		}
	}

	boot := "/System/Library/CoreServices/boot.efi"

	err = volume.WriteFile(boot, []byte("unchanged"), 0644)
	if err != nil {
		t.Fatal(err)
	}

	writeRecoveryVersion(t, volume.(*hfsplus.Volume), "27.3", "27D20")

	err = addJob(volume.(*hfsplus.Volume), []byte("job"), []byte("script"))
	if err == nil || !strings.Contains(err.Error(), "incompatible Recovery") {
		t.Fatalf("foreign Recovery: %v", err)
	}

	err = volume.DeleteFile(versionPath)
	if err != nil {
		t.Fatal(err)
	}

	writeRecoveryVersion(t, volume.(*hfsplus.Volume), "26.6.2", "25G83")

	err = volume.Close()
	if err != nil {
		t.Fatal(err)
	}

	src, err := os.Open(raw)
	if err != nil {
		t.Fatal(err)
	}

	defer src.Close()

	dst, err := os.Create(filepath.Join(dir, "recovery.partial"))
	if err != nil {
		t.Fatal(err)
	}

	defer dst.Close()

	_, err = dst.Seek(partitionStart, io.SeekStart)
	if err != nil {
		t.Fatal(err)
	}

	size, err := io.Copy(dst, src)
	if err != nil {
		t.Fatal(err)
	}

	job := []byte("#!/bin/sh\necho test\n")

	err = installJob(dst, job)
	if err != nil {
		t.Fatal(err)
	}

	err = installJob(dst, job)
	if err == nil {
		t.Fatal("duplicate job accepted")
	}

	reader, err := hfsplus.Open(io.NewSectionReader(dst, partitionStart, size), size)
	if err != nil {
		t.Fatal(err)
	}

	defer reader.Close()

	err = verifyRecoveryFile(reader, scriptPath, job)
	if err != nil {
		t.Fatal(err)
	}

	got, err := reader.ReadFile(boot)
	if err != nil || string(got) != "unchanged" {
		t.Fatalf("boot file changed: %q, %v", got, err)
	}

	prefix := make([]byte, partitionStart)
	_, err = dst.ReadAt(prefix, 0)

	if err != nil || !bytes.Equal(prefix, make([]byte, len(prefix))) {
		t.Fatal("partition write escaped into GPT area")
	}

	part := recoveryPartition{io.NewSectionReader(dst, partitionStart, size), dst}

	invalidOffsets := []int64{-1, size - 1, size, 1 << 62}

	for _, off := range invalidOffsets {
		_, err = part.WriteAt([]byte("xx"), off)
		if err == nil {
			t.Fatalf("allowed out-of-partition write at %d", off)
		}
	}
}
