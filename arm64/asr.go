package arm64

import (
	"bytes"
	"context"
	"crypto/sha1"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"howett.net/plist"

	"github.com/coalaura/mago/internal/ui"
)

// The 26C91 OS member (141-78788-090.dmg.aea) is stored without ZIP
// compression. ASR requests random validation spans followed by an ordered
// payload. The encrypted image goes to the guest unchanged.
const (
	osImageOffset   = 12_650_815_081
	osImageSize     = 11_274_289_152
	asrChunk        = 128 << 10
	asrPort         = 12345
	asrCommandLimit = 64 << 10
	asrCommandEnd   = "</plist>"
)

type asrImage struct {
	remote                uint16
	size, offset, acked   uint64
	monitor               *restoreMonitor
	prefetch              *extentPrefetch
	read                  func(offset, size int64) io.Reader
	file                  *os.File
	stream                io.Reader
	buffer                []byte
	checksum, initialized bool
}

// During remote ASR and volume transfers the USB thread drains one validated
// range while the worker fills the other buffer. Validation reads and
// local IPSWs stay synchronous.
type extentPrefetch struct {
	source         *appleExtent
	cancel         context.CancelFunc
	ready          chan error
	buffer, unread []byte
}

func (image *asrImage) close() {
	if image == nil {
		return
	}

	if image.prefetch != nil {
		image.prefetch.close()
		image.prefetch = nil
	}

	if image.file != nil {
		image.file.Close()
		image.file = nil
	}
}

func (session *restoreSession) startASR(port uint16) error {
	image := &asrImage{remote: port, size: osImageSize, monitor: session.monitor}

	if session.media.source == "apple" {
		image.read = appleImageReader(session.ctx, session.downloadClient())
	} else {
		file, err := os.Open(session.media.source)
		if err != nil {
			return err
		}

		image.file = file

		image.read = func(offset, size int64) io.Reader {
			return io.NewSectionReader(file, osImageOffset+offset, size)
		}
	}

	var magic [4]byte

	_, err := io.ReadFull(image.read(0, 4), magic[:])
	if err != nil {
		image.close()

		return fmt.Errorf("reading ASR image header: %w", err)
	}

	if string(magic[:]) != "AEA1" {
		image.close()

		return errors.New("missing 26C91 encrypted system image")
	}

	if !ui.Quiet {
		ui.Log.Subf("Serving the encrypted OS image via ASR on guest port %d\n", port)
	}

	session.addService(&restoreMux{image: image})

	return nil
}

// ASR uses unprefixed XML plists on a second USBMux stream.
func (image *asrImage) command(msg dict) ([]byte, error) {
	if image.stream != nil {
		return nil, errors.New("ASR command after payload started")
	}

	switch msg["Command"] {
	case "Initiate":
		image.checksum = msg["Checksum Chunks"] == true
		image.initialized = true
		ui.Debug("VMApple | ASR initiated (%d bytes, checksum chunks=%t)", image.size, image.checksum)

		info := dict{
			"Version":             uint64(1),
			"Stream ID":           uint64(1),
			"FEC Slice Stride":    uint64(40),
			"Packet Payload Size": uint64(1450),
			"Packets Per FEC":     uint64(25),
			"Payload":             dict{"Port": uint64(1), "Size": image.size},
		}

		if image.checksum {
			info["Checksum Chunk Size"] = uint64(asrChunk)
		}

		return plist.Marshal(info, plist.XMLFormat)
	case "OOBData":
		offset, hasOffset := msg["OOB Offset"].(uint64)
		size, hasSize := msg["OOB Length"].(uint64)

		if !image.initialized || !hasOffset || !hasSize || size == 0 || size > plistLimit || offset > image.size || size > image.size-offset {
			return nil, errors.New("invalid ASR validation range")
		}

		ui.Debug("VMApple | ASR validating offset=%d length=%d", offset, size)

		data := make([]byte, size)

		_, err := io.ReadFull(image.read(int64(offset), int64(size)), data)
		if err != nil {
			return nil, fmt.Errorf("ASR validation at byte %d: %w", offset, err)
		}

		return data, nil
	case "Payload":
		if !image.initialized {
			return nil, errors.New("uninitialized ASR transfer")
		}

		image.stream = image.read(0, int64(image.size))
		if source, ok := image.stream.(*appleExtent); ok {
			image.prefetch = prefetchExtent(source)
			image.stream = image.prefetch
		}

		image.monitor.payload(image.remote, image.size, 0)
		ui.Debug("VMApple | ASR payload started on guest port %d", image.remote)

		return nil, nil
	}

	return nil, fmt.Errorf("unknown ASR command %.64q", msg["Command"])
}

func (mux *restoreMux) consumeASR(data []byte) error {
	mux.incoming = append(mux.incoming, data...)

	for {
		mux.incoming = bytes.TrimLeft(mux.incoming, " \r\n\t")

		end := bytes.Index(mux.incoming, []byte(asrCommandEnd))
		if end < 0 {
			if len(mux.incoming) > asrCommandLimit {
				return errors.New("oversized ASR command")
			}

			return nil
		}

		end += len(asrCommandEnd)

		var msg dict

		format, err := plist.Unmarshal(mux.incoming[:end], &msg)
		if end > asrCommandLimit || err != nil || format != plist.XMLFormat {
			return errors.New("invalid ASR command")
		}

		mux.incoming = mux.incoming[end:]

		reply, err := mux.image.command(msg)
		if err != nil {
			return err
		}

		if len(mux.outgoing)+len(reply) > plistLimit {
			return errors.New("excessive ASR validation queue")
		}

		mux.outgoing = append(mux.outgoing, reply...)
	}
}

func (image *asrImage) next() ([]byte, error) {
	if image.stream == nil || image.offset == image.size {
		return nil, nil
	}

	size := min(uint64(asrChunk), image.size-image.offset)

	// The mux drains each chunk before requesting the next one.
	if image.buffer == nil {
		image.buffer = make([]byte, asrChunk+sha1.Size)
	}

	data := image.buffer[:size]

	_, err := io.ReadFull(image.stream, data)
	if err != nil {
		return nil, fmt.Errorf("ASR at byte %d: %w", image.offset, err)
	}

	if image.checksum {
		// ASR's legacy per-chunk transport checksum, not a trust decision.
		sum := sha1.Sum(data)
		data = append(data, sum[:]...)
	}

	image.offset += size

	return data, nil
}

// Pending includes the unsent chunk tail and bytes in flight. Subtracting
// it from the wire total keeps progress valid across TCP sequence wraps.
func (image *asrImage) acknowledge(pending uint64) {
	if image.offset == 0 || image.acked == image.size {
		return
	}

	wireBytes := image.offset

	if image.checksum {
		chunks := (image.offset + asrChunk - 1) / asrChunk
		wireBytes += chunks * sha1.Size
	}

	if pending >= wireBytes {
		return
	}

	// Count the final short chunk only after its checksum arrives.
	acked := wireBytes - pending

	if pending == 0 {
		acked = image.offset
	} else if image.checksum {
		acked = acked / (asrChunk + sha1.Size) * asrChunk
	}

	if acked <= image.acked {
		return
	}

	before := image.acked
	image.acked = acked

	if before == 0 {
		ui.Debug("VMApple | ASR first payload acknowledgement (%d bytes, port=%d)", acked, image.remote)
	}

	image.monitor.payload(image.remote, image.size, acked)
}

func (reader *extentPrefetch) fetch() {
	reader.ready <- reader.source.fill()
}

func (reader *extentPrefetch) Read(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}

	if len(reader.unread) == 0 {
		err := <-reader.ready
		if err != nil {
			// No more fetches. Leave the result for later reads or close.
			reader.ready <- err

			return 0, err
		}

		source := reader.source
		reader.buffer, source.buffer = source.buffer, reader.buffer

		reader.unread = source.unread
		source.unread = nil

		go reader.fetch()
	}

	count := copy(data, reader.unread)
	reader.unread = reader.unread[count:]

	return count, nil
}

func (reader *extentPrefetch) close() {
	reader.cancel()
	<-reader.ready
}

func prefetchExtent(source *appleExtent) *extentPrefetch {
	ctx, cancel := context.WithCancel(source.ctx)
	source.ctx = ctx

	reader := &extentPrefetch{
		source: source,
		cancel: cancel,
		ready:  make(chan error, 1),
	}

	go reader.fetch()

	return reader
}

func appleImageReader(ctx context.Context, client *http.Client) func(int64, int64) io.Reader {
	return func(offset, size int64) io.Reader {
		start := osImageOffset + offset

		return &appleExtent{ctx: ctx, client: client, offset: start, end: start + size, retries: 2}
	}
}

func mediaClient() *http.Client {
	return &http.Client{
		Timeout: 2 * time.Minute,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
