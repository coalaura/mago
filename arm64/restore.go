package arm64

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/go-compressions/lzfse"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/transfer"
	"github.com/coalaura/mago/internal/ui"
)

// Direct kernel boot uses a different build from the firmware probe.
const (
	IPSWBuild     = "26C91"
	ipswSize      = 25_731_481_818
	ipswURL       = "https://updates.cdn-apple.com/2026FallFCS/b4fd2908-58c9-4027-b19b-0a631089ba22/UniversalMac_27.3.1_26C91_Restore.ipsw"
	ipswRangeSize = 16 << 20
)

type im4p struct {
	Magic       string `asn1:"ia5"`
	Kind        string `asn1:"ia5"`
	Description string `asn1:"ia5"`
	Payload     []byte
}

type restorePart struct {
	name, kind                       string
	offset, compressed, packed, size int64
	im4pHash, hash                   string
}

type appleExtent struct {
	ctx         context.Context
	client      *http.Client
	offset, end int64
	retries     int
	buffer      []byte
	unread      []byte
}

type multiUnwrapper interface {
	Unwrap() []error
}

type errorMatcher interface {
	error
	Is(error) bool
}

var errRangeUnavailable = errors.New("temporary IPSW range failure")

// VirtualMac2,1 (vma2macosap) erase identity. Each offset points past the
// local ZIP header to the start of the deflated IM4P container.
var restoreParts = [...]restorePart{
	{ // kernelcache.release.vma2
		name:       "kernel",
		kind:       "krnl",
		offset:     25_707_997_257,
		compressed: 23_293_292,
		packed:     23_325_952,
		size:       82_149_376,
		im4pHash:   "bfbf5442c079ec22648f297f31c98c351c153da6ce16f0cc78d5f0f74dd9b9b4",
		hash:       "3fb991bc96a0dfd1bdf03cd4314505abb3d6c89d19609490e7b7727379e1e847",
	},
	{ // Firmware/all_flash/DeviceTree.vma2macosap.im4p
		name:       "devicetree",
		kind:       "dtre",
		offset:     24_145_511_505,
		compressed: 6_555,
		packed:     6_597,
		size:       61_216,
		im4pHash:   "370684e3921e9a2e3050a270f7cd0b4bca116254559b4758754598aba125d88f",
		hash:       "c4eafd8d51712a31decb7c337695e14db16e968b9b2bd55e3fb6010a4318a903",
	},
	{ // Firmware/141-78556-092.dmg.trustcache
		name:       "trustcache",
		kind:       "rtsc",
		offset:     23_941_603_101,
		compressed: 22_495,
		packed:     23_455,
		size:       23_432,
		im4pHash:   "cc89fb5593fdec008d424c8fa90bc7f357188cbbfd402e7f571cbb9ef2cababd",
		hash:       "5cc5cf8a1f401bca2c9826a49d2fd73d4562058de2d8bcf90a433c05a18d1f9d",
	},
	{ // 141-78556-092.dmg
		name:       "ramdisk",
		kind:       "rdsk",
		offset:     1_341_995_807,
		compressed: 324_473_441,
		packed:     383_778_843,
		size:       383_778_816,
		im4pHash:   "413049cebfaa639f8e050364c7ba68fa835e96f70bc1f795f3d5c15888554789",
		hash:       "c158927441453fb08310ef1c9360c864c5c7d06dc527d962ad5d1d50eb707359",
	},
}

func (extent *appleExtent) Read(data []byte) (int, error) {
	err := extent.fill()
	if err != nil {
		return 0, err
	}

	count := copy(data, extent.unread)
	extent.unread = extent.unread[count:]

	return count, nil
}

func (extent *appleExtent) fill() error {
	// fetch publishes bytes and advances the offset only after validating
	// the entire range. Retrying here cannot duplicate a partial ASR chunk.
	for attempt := 0; len(extent.unread) == 0; attempt++ {
		err := extent.fetch()
		if err == nil {
			break
		}

		if attempt >= extent.retries || !retryableRangeError(err) {
			return err
		}

		ui.Debug("VMApple | retrying IPSW range at %d (%d/%d): %v", extent.offset, attempt+1, extent.retries, err)

		select {
		case <-extent.ctx.Done():
			return extent.ctx.Err()
		case <-time.After(time.Second << attempt):
		}
	}

	return nil
}

func (extent *appleExtent) fetch() error {
	if extent.offset >= extent.end {
		return io.EOF
	}

	req, err := http.NewRequestWithContext(extent.ctx, http.MethodGet, ipswURL, nil)
	if err != nil {
		return err
	}

	size := min(ipswRangeSize, extent.end-extent.offset)
	span := fmt.Sprintf("%d-%d", extent.offset, extent.offset+size-1)
	req.Header.Set("Range", "bytes="+span)
	req.Header.Set("Accept-Encoding", "identity")

	response, err := extent.client.Do(req)
	if err != nil {
		return err
	}

	defer response.Body.Close()

	switch response.StatusCode {
	case http.StatusRequestTimeout, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return fmt.Errorf("%w: HTTP %d", errRangeUnavailable, response.StatusCode)
	}

	expected := fmt.Sprintf("bytes %s/%d", span, ipswSize)

	header := response.Header.Get("Content-Range")
	if response.StatusCode != http.StatusPartialContent || header != expected {
		return fmt.Errorf("expected %s from Apple, got HTTP %d (%q)", expected, response.StatusCode, header)
	}

	// Reuse the first (largest) range buffer. Read one extra byte to detect oversized responses.
	if extent.buffer == nil {
		extent.buffer = make([]byte, size+1)
	}

	count, err := io.ReadFull(response.Body, extent.buffer[:size+1])
	if int64(count) < size && (isBareEOF(err) || isBareReadError(err, io.ErrUnexpectedEOF)) {
		return fmt.Errorf("truncated IPSW range %s: %w", span, io.ErrUnexpectedEOF)
	}

	if err != nil && !isBareReadError(err, io.ErrUnexpectedEOF) {
		return err
	}

	if int64(count) != size {
		return errors.New("incorrect IPSW range length")
	}

	extent.unread = extent.buffer[:count]
	extent.offset += size

	return nil
}

func (part *restorePart) decode(input io.Reader) (io.Reader, error) {
	data, err := io.ReadAll(input)
	if err != nil {
		return nil, err
	}

	if int64(len(data)) != part.packed || host.Digest(data) != part.im4pHash {
		return nil, errors.New("invalid IM4P checksum")
	}

	var image im4p

	rest, err := asn1.Unmarshal(data, &image)
	if err != nil || len(rest) != 0 || image.Magic != "IM4P" || image.Kind != part.kind {
		return nil, errors.New("invalid IM4P container")
	}

	payload := image.Payload

	if part.kind == "krnl" || part.kind == "dtre" {
		payload, err = lzfse.DecompressLimit(payload, int(part.size))
		if err != nil {
			return nil, err
		}
	}

	return bytes.NewReader(payload), nil
}

func (part *restorePart) extract(ctx context.Context, path string, src io.Reader) error {
	if !ui.Quiet && part.compressed > 1<<20 {
		defer ui.Progress.Clear()

		src = io.TeeReader(src, &ui.Transfer{Label: part.name, Size: part.compressed, Last: time.Now()})
	}

	stream := flate.NewReader(transfer.Reader(ctx, src))
	defer stream.Close()

	input := io.LimitReader(stream, part.packed+1)

	var (
		packed hash.Hash
		raw    io.Reader
	)

	if part.kind == "rdsk" {
		// Stream the uncompressed APFS image, hashing the IM4P header and payload together.
		packed = sha256.New()
		raw = io.TeeReader(input, packed)

		var header [27]byte

		_, err := io.ReadFull(raw, header[:])
		if err != nil {
			return err
		}

		size := int64(binary.BigEndian.Uint32(header[23:]))
		if string(header[8:12]) != "IM4P" || string(header[14:18]) != "rdsk" || size != part.size {
			return errors.New("invalid restore ramdisk header")
		}
	} else {
		var err error

		raw, err = part.decode(input)
		if err != nil {
			return err
		}
	}

	file, err := os.CreateTemp(filepath.Dir(path), ".restore-*")
	if err != nil {
		return err
	}

	defer os.Remove(file.Name())

	sum := sha256.New()
	count, err := io.Copy(io.MultiWriter(file, sum), raw)

	err = errors.Join(err, file.Close())
	if err != nil {
		return err
	}

	badContainer := packed != nil && fmt.Sprintf("%x", packed.Sum(nil)) != part.im4pHash
	if count != part.size || fmt.Sprintf("%x", sum.Sum(nil)) != part.hash || badContainer {
		return errors.New("component does not match the pinned restore image")
	}

	return os.Rename(file.Name(), path)
}

func prepareRestore(ctx context.Context, source string) (string, error) {
	var local *os.File

	label := "Apple"

	if source != "apple" {
		label = source

		info, err := os.Stat(source)
		if err != nil {
			return "", err
		}

		if !info.Mode().IsRegular() || info.Size() != ipswSize {
			return "", fmt.Errorf("expected the macOS 27.3.1 (%s) UniversalMac restore IPSW", IPSWBuild)
		}

		local, err = os.Open(source)
		if err != nil {
			return "", err
		}

		defer local.Close()
	}

	dir := filepath.Join(host.CacheDir(), "VMApple-"+IPSWBuild)

	err := os.MkdirAll(dir, 0700)
	if err != nil {
		return "", err
	}

	guard, err := host.Lock(filepath.Join(dir, "restore.lock"))
	if err != nil {
		return "", err
	}

	defer guard.Close()

	client := &http.Client{
		Timeout: 2 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for index := range restoreParts {
		part := &restoreParts[index]

		path := filepath.Join(dir, part.name)
		if local == nil && host.Exists(path) {
			err = transfer.VerifyFile(ctx, path, part.hash)
			if err != nil {
				return "", err
			}

			continue
		}

		var src io.Reader

		if local != nil {
			src = io.NewSectionReader(local, part.offset, part.compressed)
		} else {
			src = &appleExtent{
				ctx:    ctx,
				client: client,
				offset: part.offset,
				end:    part.offset + part.compressed,
			}
		}

		if !ui.Quiet {
			ui.Log.Subf("Reading %s from %s\n", part.name, label)
		}

		err = part.extract(ctx, path, src)
		if err != nil {
			return "", fmt.Errorf("%s (%s): %w", part.name, IPSWBuild, err)
		}
	}

	return dir, nil
}

func retryableRangeError(err error) bool {
	if errors.Is(err, errRangeUnavailable) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) {
		return true
	}

	failure, ok := errors.AsType[net.Error](err)

	return ok && failure.Timeout()
}

// Only EOF itself indicates an empty range. Preserve transport errors
// that implement Is to match EOF without wrapping it.
func isBareEOF(err error) bool {
	_, custom := errors.AsType[errorMatcher](err)

	return !custom && isBareReadError(err, io.EOF)
}

// ReadFull reports short reads with EOF or ErrUnexpectedEOF. A transport
// error wrapping or joining either sentinel still invalidates the response.
func isBareReadError(err, target error) bool {
	var joined multiUnwrapper

	return errors.Is(err, target) && errors.Unwrap(err) == nil && !errors.As(err, &joined)
}
