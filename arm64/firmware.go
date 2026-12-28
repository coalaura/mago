package arm64

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/go-compressions/lzfse"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/ui"
)

// The extent and resource fork offsets are specific to AVPBooter.vmapple2
// (iBoot-10151.140.19) in the 23G93 restore image.
const (
	firmwareName = "AVPBooter.vmapple2-23G93.bin"
	firmwareURL  = "https://updates.cdn-apple.com/2024SummerFCS/fullrestores/062-52859/932E0A8F-6644-4759-82DA-F8FA8DEA806A/UniversalMac_14.6.1_23G93_Restore.ipsw"
	firmwareSize = 214_904
	firmwareHash = "fd4973e42e609751830df6f3dd2d2b2ad2309fe38f0ca0f5aba02dcbefe45f91"

	restoreSize   = 14_790_601_661
	extentStart   = 5_349_700_747
	extentSize    = 859_848
	extentEnd     = extentStart + extentSize - 1
	extentHash    = "c346f0e626d553313ee93cb02f4c0e62a556b96cd474b58067ef786722ec6340"
	forkStart     = 876_544
	forkSize      = 116_335
	forkTableSize = 5 * 4
	forkChunkSize = 64 << 10
)

func firmwareDir() string {
	return filepath.Join(".mago", "arm64")
}

func prepareFirmware(ctx context.Context, source string) (string, error) {
	path, err := firmwarePath(ctx, source)
	if err != nil {
		return "", err
	}

	err = initFirmwareState(firmwareDir())
	if err != nil {
		return "", err
	}

	return path, nil
}

// Disk boots resolve the ROM without initializing probe state.
func firmwarePath(ctx context.Context, source string) (string, error) {
	if source == "apple" {
		path, err := cachedFirmware(ctx)
		if err != nil {
			return "", fmt.Errorf("AVPBooter: %w", err)
		}

		source = path
	}

	info, err := os.Stat(source)
	if err != nil {
		return "", err
	}

	if !info.Mode().IsRegular() || info.Size() < 4 || info.Size() > 1<<20 || info.Size()%4 != 0 {
		return "", errors.New("expected a raw ARM64 firmware image (4 bytes to 1 MiB, word aligned)")
	}

	return source, nil
}

func initFirmwareState(dir string) error {
	err := os.MkdirAll(dir, 0700)
	if err != nil {
		return err
	}

	guard, err := host.Lock(filepath.Join(dir, "init.lock"))
	if err != nil {
		return err
	}

	defer guard.Close()

	identity := filepath.Join(dir, "ecid")
	if !host.Exists(identity) {
		err = host.WriteFile(identity, []byte(host.RandomHex(8)+"\n"))
		if err != nil {
			return err
		}
	}

	// The engine opens both disks read-only and treats a missing root disk as zeroes.
	aux := filepath.Join(dir, "aux.img")
	if host.Exists(aux) {
		return nil
	}

	file, err := os.CreateTemp(dir, ".aux-*")
	if err != nil {
		return err
	}

	defer os.Remove(file.Name())

	err = host.MarkSparse(file)
	if err == nil {
		err = file.Truncate(32 << 20)
	}

	err = errors.Join(err, file.Close())
	if err != nil {
		return err
	}

	return os.Rename(file.Name(), aux)
}

func cachedFirmware(ctx context.Context) (string, error) {
	dir := host.CacheDir()

	err := os.MkdirAll(dir, 0700)
	if err != nil {
		return "", err
	}

	path := filepath.Join(dir, firmwareName)

	guard, err := host.Lock(path + ".lock")
	if err != nil {
		return "", err
	}

	defer guard.Close()

	if host.Exists(path) {
		err = verifyCachedFirmware(path)
		if err != nil {
			return "", err
		}

		return path, nil
	}

	raw, err := fetchFirmware(ctx)
	if err != nil {
		return "", err
	}

	err = host.WriteFile(path, raw)
	if err != nil {
		return "", err
	}

	return path, nil
}

func verifyCachedFirmware(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}

	if !info.Mode().IsRegular() || info.Size() != firmwareSize {
		return fmt.Errorf("invalid firmware cache entry, remove %s and retry", path)
	}

	file, err := os.Open(path)
	if err != nil {
		return err
	}

	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, firmwareSize+1))
	if err != nil {
		return err
	}

	if host.Digest(data) != firmwareHash {
		return fmt.Errorf("invalid firmware checksum, remove %s and retry", path)
	}

	return nil
}

func fetchFirmware(ctx context.Context) ([]byte, error) {
	if !ui.Quiet {
		ui.Log.Stepln("Fetching VMApple firmware from Apple (840 KiB)")
	}

	client := http.Client{
		Timeout: 45 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, firmwareURL, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", extentStart, extentEnd))
	req.Header.Set("Accept-Encoding", "identity")

	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}

	defer response.Body.Close()

	return readFirmwareRange(response)
}

func readFirmwareRange(response *http.Response) ([]byte, error) {
	expected := fmt.Sprintf("bytes %d-%d/%d", extentStart, extentEnd, restoreSize)

	header := response.Header.Get("Content-Range")
	if response.StatusCode != http.StatusPartialContent || header != expected {
		return nil, fmt.Errorf("expected a partial restore image response, got HTTP %d (%q)", response.StatusCode, header)
	}

	buf, err := io.ReadAll(io.LimitReader(response.Body, extentSize+1))
	if err != nil {
		return nil, err
	}

	if len(buf) != extentSize || host.Digest(buf) != extentHash {
		return nil, errors.New("invalid restore image extent checksum")
	}

	// One LZFSE extent contains the file's compressed resource fork.
	block, err := lzfse.DecompressLimit(buf, 1<<20)
	if err != nil {
		return nil, err
	}

	if len(block) != 1<<20 {
		return nil, errors.New("invalid restore image extent size")
	}

	raw, err := decodeFirmwareFork(block[forkStart : forkStart+forkSize])
	if err != nil {
		return nil, err
	}

	if host.Digest(raw) != firmwareHash {
		return nil, errors.New("invalid extracted AVPBooter checksum")
	}

	return raw, nil
}

// The fork holds an offset table and four raw LZVN chunks. Supply each
// chunk's frame header to the bounded decoder, including the short tail.
func decodeFirmwareFork(fork []byte) ([]byte, error) {
	if len(fork) < forkTableSize {
		return nil, errors.New("truncated firmware chunk table")
	}

	start := binary.LittleEndian.Uint32(fork)
	if start != forkTableSize {
		return nil, errors.New("invalid firmware chunk range")
	}

	raw := make([]byte, 0, firmwareSize)
	frame := make([]byte, 0, len(fork)+16)

	for offset := 4; offset < forkTableSize; offset += 4 {
		end := binary.LittleEndian.Uint32(fork[offset:])
		if end <= start || int(end) > len(fork) {
			return nil, errors.New("invalid firmware chunk range")
		}

		count := min(forkChunkSize, firmwareSize-len(raw))
		frame = append(frame[:0], "bvxn"...)
		frame = binary.LittleEndian.AppendUint32(frame, uint32(count))
		frame = binary.LittleEndian.AppendUint32(frame, end-start)
		frame = append(frame, fork[start:end]...)
		frame = append(frame, "bvx$"...)

		chunk, err := lzfse.DecompressLimit(frame, count)
		if err != nil {
			return nil, err
		}

		if len(chunk) != count {
			return nil, errors.New("invalid firmware chunk size")
		}

		raw = append(raw, chunk...)
		start = end
	}

	return raw, nil
}
