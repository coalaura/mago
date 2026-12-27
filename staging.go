package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/coalaura/mago/internal/host"
)

// FAT32 files must be smaller than 4 GiB. Split on cluster boundaries so the parts stay contiguous.
const packageChunk = 3 * gib

// Recovery formats only the new scratch partition. The installer no longer needs it after handoff.
func installerDisks(ctx context.Context, work, path string, size int64, packageID, stageID string) error {
	err := packageDisk(ctx, work, path, size, packageID)
	if err != nil {
		return err
	}

	file, err := os.OpenFile(filepath.Join(work, "stage.img"), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}

	defer file.Close()

	err = host.MarkSparse(file)
	if err != nil {
		return err
	}

	length := stageSize(size)

	err = partition(file, "MAGOSTAGE", hfsType, stageID, length/512, length+2*partitionStart)
	if err != nil {
		return err
	}

	return file.Sync()
}

// OpenVMM reads the GPT and FAT metadata from package.img and the intervening sectors
// directly from the verified InstallAssistant, zero-padding its final partial sector.
func packageDisk(ctx context.Context, work, path string, size int64, id string) error {
	// Windows resolves paths through UTF-16 and can replace malformed bytes.
	// Check the original input as well as the final descriptor path below.
	if !utf8.ValidString(path) {
		return errors.New("installer cache path must be valid UTF-8")
	}

	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}

	if !utf8.ValidString(path) || strings.ContainsAny(path, "\"\r\n\x00") {
		return errors.New("installer cache path cannot be represented in a disk descriptor")
	}

	if size <= 0 || size > 32*gib {
		return errors.New("invalid installer size")
	}

	offsets := make([]int64, (size+packageChunk-1)/packageChunk)
	parts := make([]extent, len(offsets))

	for index := range parts {
		parts[index] = extent{
			name:     fmt.Sprintf("PKG%02d.BIN", index),
			size:     min(packageChunk, size-int64(index)*packageChunk),
			external: &offsets[index],
		}
	}

	image := filepath.Join(work, "package.img")

	_, err = volume(ctx, image, "MAGOPKG", id, 0, nil, parts...)
	if err != nil {
		return err
	}

	info, err := os.Stat(image)
	if err != nil {
		return err
	}

	for index, offset := range offsets {
		if offset < partitionStart || offset%512 != 0 || offset != offsets[0]+int64(index)*packageChunk {
			return errors.New("non-contiguous installer layout")
		}
	}

	start := offsets[0] / 512
	count := (size + 511) / 512
	end := start + count

	remaining := info.Size()/512 - end
	if remaining < 33 {
		return errors.New("installer overlaps backup GPT")
	}

	descriptor := fmt.Appendf(nil, `# Disk DescriptorFile
version=1
encoding="UTF-8"
parentCID=ffffffff
createType="twoGbMaxExtentFlat"
RDONLY %d FLAT "package.img" 0
RDONLY %d FLAT "%s" 0
RDONLY %d FLAT "package.img" %d
`, start, count, path, remaining, end)

	return host.WriteFile(filepath.Join(work, "package.vmdk"), descriptor)
}

func stageSize(size int64) int64 {
	// Leave room for the expanded app and HFS+ metadata.
	return (size + 2*gib + block - 1) / block * block
}
