package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"

	"github.com/go-filesystems/hfsplus"
	"howett.net/plist"
)

const (
	partitionStart = 1 << 20
	daemonDir      = "/System/Library/LaunchDaemons"
	daemonName     = "local.mago.recovery.plist"
	daemonPath     = daemonDir + "/" + daemonName
	scriptPath     = "/mago-recovery.sh"
	versionPath    = "/System/Library/CoreServices/SystemVersion.plist"
	maxJob         = 64 << 10
)

type recoveryVersion struct {
	ProductVersion      string
	ProductBuildVersion string
}

// The host reserves the first MiB for GPT. The secondary GPT is appended
// after we close the volume. Never let a filesystem write escape its slice.
type recoveryPartition struct {
	*io.SectionReader
	file *os.File
}

func (partition recoveryPartition) Sync() error {
	return partition.file.Sync()
}

func (partition recoveryPartition) WriteAt(buf []byte, off int64) (int, error) {
	if off < 0 || off > partition.Size() || int64(len(buf)) > partition.Size()-off {
		return 0, errors.New("write outside Recovery partition")
	}

	return partition.file.WriteAt(buf, partitionStart+off)
}

func contains(volume *hfsplus.Volume, dir, name string) (bool, error) {
	entries, err := volume.ListDir(dir)
	if err != nil {
		return false, fmt.Errorf("list %s: %w", dir, err)
	}

	for _, entry := range entries {
		if strings.EqualFold(entry.Name(), name) {
			return true, nil
		}
	}

	return false, nil
}

// Keep the shell program out of launchd's XML parser. Both files live on
// our private Recovery image, never on a volume discovered by label.
func recoveryDaemon() ([]byte, error) {
	return plist.Marshal(dict{
		"Label":             "local.mago.recovery",
		"RunAtLoad":         true,
		"KeepAlive":         false,
		"ProgramArguments":  []string{"/bin/sh", scriptPath},
		"StandardOutPath":   "/dev/console",
		"StandardErrorPath": "/dev/console",
	}, plist.XMLFormat)
}

func addJob(volume *hfsplus.Volume, daemon, script []byte) error {
	found, err := contains(volume, "/System/Library/CoreServices", "boot.efi")
	if err != nil {
		return err
	}

	if !found {
		return errors.New("missing boot.efi in Recovery")
	}

	// Recovery can be older than the full installer. Check its firmware
	// compatibility before adding any job that could touch the VM disk.
	version, err := volume.ReadFile(versionPath)
	if err != nil {
		return fmt.Errorf("read Recovery version: %w", err)
	}

	var system recoveryVersion

	_, err = plist.Unmarshal(version, &system)
	if err != nil {
		return fmt.Errorf("parse Recovery version: %w", err)
	}

	if !tahoeVersion.MatchString(system.ProductVersion) || !tahoeBuild.MatchString(system.ProductBuildVersion) {
		return fmt.Errorf("incompatible Recovery %s (%s), expected Tahoe with a 25G build", system.ProductVersion, system.ProductBuildVersion)
	}

	jobFiles := []string{scriptPath, daemonPath}

	for _, name := range jobFiles {
		found, err := contains(volume, path.Dir(name), path.Base(name))
		if err != nil {
			return err
		}

		if found {
			return fmt.Errorf("%s already exists in Recovery", name)
		}
	}

	err = writeRecoveryFile(volume, scriptPath, script)
	if err != nil {
		return err
	}

	return writeRecoveryFile(volume, daemonPath, daemon)
}

func writeRecoveryFile(volume *hfsplus.Volume, name string, data []byte) error {
	err := volume.WriteFile(name, data, 0644)
	if err != nil {
		return fmt.Errorf("write %s: %w", name, err)
	}

	err = volume.Chown(name, 0, 0)
	if err != nil {
		return err
	}

	return volume.Chmod(name, 0644)
}

func verifyRecoveryFile(volume *hfsplus.Volume, name string, want []byte) error {
	st, err := volume.Stat(name)
	if err != nil {
		return err
	}

	if st.Mode()&07777 != 0644 || st.Size() != uint64(len(want)) {
		return fmt.Errorf("metadata mismatch for %s in Recovery", name)
	}

	got, err := volume.ReadFile(name)
	if err != nil {
		return err
	}

	if !bytes.Equal(got, want) {
		return fmt.Errorf("read-back mismatch for %s in Recovery", name)
	}

	return nil
}

func installJob(file *os.File, script []byte) error {
	if len(script) == 0 || len(script) > maxJob || bytes.IndexByte(script, 0) >= 0 {
		return errors.New("invalid Recovery script")
	}

	daemon, err := recoveryDaemon()
	if err != nil {
		return err
	}

	info, err := file.Stat()
	if err != nil {
		return err
	}

	size := info.Size() - partitionStart
	if !info.Mode().IsRegular() || size < 8<<20 || size > 16<<30 || size%512 != 0 {
		return errors.New("invalid Recovery partition size")
	}

	part := recoveryPartition{io.NewSectionReader(file, partitionStart, size), file}

	volume, err := hfsplus.OpenWritableAt(part, size)
	if err != nil {
		return fmt.Errorf("open local HFS+ volume: %w", err)
	}

	err = errors.Join(addJob(volume, daemon, script), volume.Close())
	if err != nil {
		return err
	}

	reader, err := hfsplus.Open(io.NewSectionReader(file, partitionStart, size), size)
	if err != nil {
		return fmt.Errorf("reopen local HFS+ volume: %w", err)
	}

	return errors.Join(verifyRecoveryFile(reader, scriptPath, script), verifyRecoveryFile(reader, daemonPath, daemon), reader.Close())
}
