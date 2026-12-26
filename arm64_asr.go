package main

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
)

// The 26C91 OS member (141-78788-090.dmg.aea) is stored without ZIP
// compression. ASR requests random validation spans followed by an ordered
// payload. The encrypted image goes to the guest unchanged.
const (
	osImageOffset   = 12_650_815_081
	osImageSize     = 11_274_289_152
	asrChunk        = 128 << 10
	asrPort         = 12345
	asrLogInterval  = 256 << 20
	asrCommandLimit = 64 << 10
	asrCommandEnd   = "</plist>"
)

type asrImage struct {
	remote                uint16
	size, offset, acked   uint64
	started               time.Time
	read                  func(offset, size int64) io.Reader
	file                  *os.File
	stream                io.Reader
	buffer                []byte
	checksum, initialized bool
}

func (image *asrImage) close() {
	if image != nil && image.file != nil {
		image.file.Close()
		image.file = nil
	}
}

func (session *restoreSession) startASR(msg dict) error {
	if session.asr != nil {
		return errors.New("overlapping ASR requests")
	}

	port, ok := restoreDataPort(msg)
	if !ok {
		return errors.New("invalid ASR port")
	}

	if port == 0 {
		port = asrPort
	}

	if session.asset != nil && session.asset.assetPort == port {
		return errors.New("ASR port already in use for URLAsset")
	}

	image := &asrImage{remote: port, size: osImageSize}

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

	if !quiet {
		log.Subf("Serving the encrypted OS image via ASR on guest port %d\n", port)
	}

	session.asr = image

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
		debug("VMApple | ASR initiated (%d bytes, checksum chunks=%t)", image.size, image.checksum)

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

		debug("VMApple | ASR validating offset=%d length=%d", offset, size)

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
		image.started = time.Now()
		debug("VMApple | ASR payload started on guest port %d", image.remote)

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
		debug("VMApple | ASR first payload acknowledgement (%d bytes)", acked)
	}

	if !quiet && (acked/asrLogInterval != before/asrLogInterval || acked == image.size) {
		seconds := max(time.Since(image.started).Seconds(), 0.001)
		speed := float64(acked) / (1 << 20) / seconds

		log.Subf("ASR acknowledged %d of %d MiB (%d%%, %.1f MiB/s)\n", acked>>20, image.size>>20, acked*100/image.size, speed)
	}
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
