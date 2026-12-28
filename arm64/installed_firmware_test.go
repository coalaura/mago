package arm64

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-compressions/lzfse"
)

func TestInstalledROM(t *testing.T) {
	raw := bytes.Repeat([]byte{1, 2, 3, 4}, (installedROMSize-28)/4)
	copy(raw[640:], "mBoot-123.4\x00")
	chunks := (len(raw) + forkChunkSize - 1) / forkChunkSize
	fork := make([]byte, 4*(chunks+1))
	order := binary.LittleEndian

	for index := range chunks {
		order.PutUint32(fork[index*4:], uint32(len(fork)))
		chunk := raw[index*forkChunkSize : min(len(raw), (index+1)*forkChunkSize)]

		if index == 0 {
			fork = append(fork, 6)
			fork = append(fork, chunk...)
		} else {
			fork = append(fork, lzfse.CompressLZVN(chunk)...)
		}
	}

	order.PutUint32(fork[chunks*4:], uint32(len(fork)))

	disk := append(make([]byte, romScanWindow-romBlockSize, romScanWindow-romBlockSize+len(fork)), fork...)
	seal := romSeal(raw)

	read := func(ctx context.Context) ([]byte, error) {
		return scanROM(ctx, bytes.NewReader(disk), int64(len(disk)), installedROMSize, seal)
	}

	got, err := read(t.Context())
	if err != nil || !bytes.Equal(got, raw) || booterVersion(got) != "mBoot-123.4" {
		t.Fatal("cross-window read", err)
	}

	disk[romScanWindow] ^= 1

	_, err = read(t.Context())
	if !errors.Is(err, errROMAbsent) {
		t.Fatal("accepted incorrect digest", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = read(ctx)
	if !errors.Is(err, context.Canceled) {
		t.Fatal("cancel", err)
	}

	invalidForks := [][]byte{nil, fork[:28], fork[:len(fork)-1], make([]byte, len(fork))}

	for _, invalid := range invalidForks {
		_, err = unpackROM(invalid, installedROMSize)
		if err == nil {
			t.Fatal("accepted truncated or corrupt fork")
		}
	}

	// FEXT leaf at container block 1. Extents at blocks 4 and 8.
	disk = make([]byte, 32*romBlockSize)
	leaf := disk[romBlockSize : 2*romBlockSize]
	order.PutUint64(leaf[8:], 1)
	order.PutUint32(leaf[24:], 0x40000003)
	order.PutUint32(leaf[28:], 31)
	order.PutUint32(leaf[32:], 6)
	order.PutUint32(leaf[36:], 2)
	order.PutUint16(leaf[42:], 8)
	blocks := [...]int{4, 8}
	sizes := [...]uint64{romBlockSize, 23 * romBlockSize}

	for index, block := range blocks {
		order.PutUint16(leaf[56+4*index:], uint16(16*index))
		order.PutUint16(leaf[58+4*index:], uint16(16+16*index))
		order.PutUint64(leaf[64+16*index:], installedStream)
		order.PutUint64(leaf[72+16*index:], uint64(index*romBlockSize))
		value := leaf[romBlockSize-16*(index+1):]
		order.PutUint64(value, sizes[index])
		order.PutUint64(value[8:], uint64(block))
	}

	copy(disk[4*romBlockSize:], fork[:romBlockSize])
	copy(disk[8*romBlockSize:], fork[romBlockSize:])

	got, err = read(t.Context())
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatal("split extent", err)
	}

	order.PutUint64(leaf[romBlockSize-24:], ^uint64(0))

	_, err = read(t.Context())
	if !errors.Is(err, errROMAbsent) {
		t.Fatal("out-of-range extent", err)
	}
}

func TestInstalledCachePin(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MAGO_CACHE", dir)

	err := os.WriteFile(filepath.Join(dir, "root.img"), make([]byte, romBlockSize), 0600)
	if err != nil {
		t.Fatal(err)
	}

	_, err = diskFirmware(t.Context(), dir, "installed")
	if !errors.Is(err, errROMAbsent) {
		t.Fatalf("strict mode silently fell back: %v", err)
	}

	err = os.WriteFile(filepath.Join(dir, installedROMName), make([]byte, installedROMSize), 0600)
	if err != nil {
		t.Fatal(err)
	}

	_, err = diskFirmware(t.Context(), dir, "")
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Fatalf("unverified cache: %v", err)
	}
}
