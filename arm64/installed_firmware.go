package arm64

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/go-compressions/lzfse"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/ui"
)

// Virtualization.framework/Versions/A/Resources/AVPBooter.vmapple2.bin.
// 26C91 Ap,SystemVolumeCanonicalMetadata (msys), authapfs.1152921500312147548.
// SHA-256 over the ordered data hashes at offsets 0, 0x4000, ..., 0x50000.
// The last file range occupies two 4 KiB blocks. Never take expected hashes
// from the guest. The pin covers the decoded contents, independent of layout.
const (
	installedStream  = 1152921500312147548
	installedSeal    = "09788492884d2b6a2c0a32b81ec7996c99b38ce3c39ee743ca32627bdb781994"
	installedROMSize = 0x52000 // rounded to 4096 bytes
	installedROMName = "AVPBooter.vmapple2-" + IPSWBuild + ".bin"
	romScanWindow    = 8 << 20
	romBlockSize     = 4096
	romSealChunkSize = 16 << 10
	apfsExtentType   = 31
)

var errROMAbsent = errors.New("no matching AVPBooter on the installed system volume")

func diskFirmware(ctx context.Context, dir, source string) (string, error) {
	if source == "" || source == "installed" {
		path, err := installedFirmware(ctx, dir)
		if source == "installed" || !errors.Is(err, errROMAbsent) {
			return path, err
		}

		if !ui.Quiet {
			ui.Log.Subln("Couldn't locate verified " + IPSWBuild + " firmware, falling back to 23G93")
		}

		source = "apple"
	}

	return firmwarePath(ctx, source)
}

func romSeal(image []byte) string {
	seal := sha256.New()

	for len(image) > 0 {
		var chunk [romSealChunkSize]byte

		size := copy(chunk[:], image)
		padded := (size + romBlockSize - 1) &^ (romBlockSize - 1)
		sum := sha256.Sum256(chunk[:padded])
		seal.Write(sum[:])
		image = image[size:]
	}

	return fmt.Sprintf("%x", seal.Sum(nil))
}

// A decmpfs type 8 resource fork starts with one LE offset per 64 KiB
// chunk plus the end offset. 0x06 denotes a stored chunk.
func unpackROM(fork []byte, size int) ([]byte, error) {
	chunks := (size + forkChunkSize - 1) / forkChunkSize
	tableSize := 4 * (chunks + 1)
	invalid := errors.New("invalid VMApple resource fork")

	if size <= 0 || size > 1<<20 || len(fork) < tableSize || int(binary.LittleEndian.Uint32(fork)) != tableSize {
		return nil, invalid
	}

	start := tableSize

	for entry := 4; entry < tableSize; entry += 4 {
		end := int(binary.LittleEndian.Uint32(fork[entry:]))
		if end <= start || end > len(fork) || end-start > forkChunkSize+1 {
			return nil, invalid
		}

		start = end
	}

	raw := make([]byte, 0, size)
	start = tableSize

	for entry := 4; entry < tableSize; entry += 4 {
		end := int(binary.LittleEndian.Uint32(fork[entry:]))

		data := fork[start:end]
		if data[0] == 0x06 {
			data = data[1:]
		} else {
			var err error

			if len(data) >= 4 && string(data[:3]) == "bvx" {
				data, err = lzfse.DecompressLimit(data, forkChunkSize)
			} else {
				data, err = lzfse.DecompressLZVN(data, forkChunkSize)
			}

			if err != nil {
				return nil, err
			}
		}

		if (entry < tableSize-4 && len(data) != forkChunkSize) || len(data) > size-len(raw) {
			return nil, invalid
		}

		raw = append(raw, data...)
		start = end
	}

	padded := (len(raw) + romBlockSize - 1) &^ (romBlockSize - 1)
	if padded != size || len(raw)%4 != 0 {
		return nil, invalid
	}

	return raw, nil
}

// A physical APFS file extent tree leaf supplies a fast path and allows
// discontiguous resource forks. Its object ID is its container-relative block
// number. Use the records only as bounded hints, never as proof of identity.
func extentROM(disk io.ReaderAt, length, offset int64, leaf []byte, stream uint64) []byte {
	order := binary.LittleEndian

	if len(leaf) != romBlockSize {
		return nil
	}

	objectType := order.Uint32(leaf[24:])
	subtype := order.Uint32(leaf[28:])
	flags := order.Uint32(leaf[32:])

	if objectType != 0x40000003 || subtype != apfsExtentType || flags != 6 {
		return nil
	}

	objectID := order.Uint64(leaf[8:])
	if objectID > uint64(offset/romBlockSize) {
		return nil
	}

	base := offset - int64(objectID)*romBlockSize

	count := int(order.Uint32(leaf[36:]))
	keys := 56 + int(order.Uint16(leaf[42:]))

	if count < 1 || keys < 56+4*count || keys >= romBlockSize {
		return nil
	}

	var fork []byte

	for index := range count {
		entry := leaf[56+4*index:]

		key := keys + int(order.Uint16(entry))
		value := romBlockSize - int(order.Uint16(entry[2:]))

		if key+16 > romBlockSize || value < key+16 || value+16 > romBlockSize {
			return nil
		}

		if order.Uint64(leaf[key:]) != stream {
			continue
		}

		if order.Uint64(leaf[key+8:]) != uint64(len(fork)) {
			return nil
		}

		extentSize := int64(order.Uint64(leaf[value:]) & ((1 << 56) - 1))
		if extentSize == 0 || extentSize%romBlockSize != 0 || extentSize > (1<<20)-int64(len(fork)) {
			return nil
		}

		block := order.Uint64(leaf[value+8:])
		if block == 0 || block > uint64((length-base)/romBlockSize) {
			return nil
		}

		position := base + int64(block)*romBlockSize
		if extentSize > length-position {
			return nil
		}

		start := len(fork)
		fork = slices.Grow(fork, int(extentSize))[:start+int(extentSize)]

		_, err := disk.ReadAt(fork[start:], position)
		if err != nil {
			return nil
		}
	}

	return fork
}

// Read-only scan of the installed APFS container. ASR can relocate the
// extent, so no partition address or particular installation is assumed.
// The extra lookahead covers a fork crossing the end of a read window.
func scanROM(ctx context.Context, disk io.ReaderAt, length int64, size int, seal string) ([]byte, error) {
	chunks := (size + forkChunkSize - 1) / forkChunkSize
	tableSize := 4 * (chunks + 1)
	window := make([]byte, romScanWindow+tableSize+chunks*(forkChunkSize+1))

	for base := int64(0); base < length; base += romScanWindow {
		err := ctx.Err()
		if err != nil {
			return nil, err
		}

		data := window[:min(int64(len(window)), length-base)]

		_, err = disk.ReadAt(data, base)
		if err != nil {
			return nil, err
		}

		for offset := 0; offset < romScanWindow && offset+tableSize <= len(data); offset += romBlockSize {
			fork := data[offset:]
			position := base + int64(offset)

			if len(fork) >= romBlockSize && binary.LittleEndian.Uint32(fork[28:]) == apfsExtentType {
				extents := extentROM(disk, length, position, fork[:romBlockSize], installedStream)

				raw := verifiedROM(extents, size, seal)
				if raw != nil {
					ui.Debug("VMApple | located verified firmware via APFS file extent leaf at %#x", position)

					return raw, nil
				}
			}

			if int(binary.LittleEndian.Uint32(fork)) != tableSize {
				continue
			}

			raw := verifiedROM(fork, size, seal)
			if raw != nil {
				ui.Debug("VMApple | verified firmware at root offset %#x", position)

				return raw, nil
			}
		}

		if base > 0 && base%(4<<30) == 0 {
			ui.Debug("VMApple | firmware search %d GiB", base>>30)
		}
	}

	return nil, errROMAbsent
}

func verifiedROM(fork []byte, size int, seal string) []byte {
	if fork == nil {
		return nil
	}

	raw, err := unpackROM(fork, size)
	if err != nil || romSeal(raw) != seal {
		return nil
	}

	return raw
}

func installedFirmware(ctx context.Context, dir string) (string, error) {
	cache := host.CacheDir()

	err := os.MkdirAll(cache, 0700)
	if err != nil {
		return "", err
	}

	path := filepath.Join(cache, installedROMName)

	guard, err := host.Lock(path + ".lock")
	if err != nil {
		return "", err
	}

	defer guard.Close()

	info, err := os.Lstat(path)
	if err == nil {
		if !info.Mode().IsRegular() || info.Size() > installedROMSize || info.Size()%4 != 0 {
			return "", fmt.Errorf("invalid firmware cache entry %s", path)
		}

		raw, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}

		if romSeal(raw) != installedSeal {
			return "", fmt.Errorf("installed firmware checksum mismatch, remove %s and retry", path)
		}

		return path, nil
	}

	if !os.IsNotExist(err) {
		return "", err
	}

	disk, err := os.Open(filepath.Join(dir, "root.img"))
	if err != nil {
		return "", err
	}

	defer disk.Close()

	info, err = disk.Stat()
	if err != nil {
		return "", err
	}

	if !ui.Quiet {
		ui.Log.Stepln("Looking for " + IPSWBuild + " VMApple firmware on the installed disk (read only)")
	}

	raw, err := scanROM(ctx, disk, info.Size(), installedROMSize, installedSeal)
	if err != nil {
		return "", err
	}

	err = host.WriteFile(path, raw)
	if err != nil {
		return "", err
	}

	return path, nil
}
