package arm64

import (
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"
	"time"

	"github.com/coalaura/mago/internal/ui"
)

const (
	fileChunk   = 8192
	volumeChunk = 64 << 10
	aeaHeader   = "AEA1"
)

// The guest uses the authenticated 26C91 manifest digest for personalization.
// SourceBootObject sends the unchanged AEA member, which has its own SHA-384.
type aeaPin struct {
	manifest, archive string
}

type volumePart struct {
	path                 string
	offset, packed, size int64
}

// One transfer per control stream. Small objects have already passed
// verification. For a volume, verify the stream before the final chunk
// and FileDataDone. The mux encodes each chunk before asking for another.
type bootStream struct {
	reader            io.Reader
	size, remaining   int64
	buffer            []byte
	prefetch          *extentPrefetch
	compressed        *bufio.Reader
	encrypted, binary bool
	started           time.Time
	file              *os.File
	inflater          io.ReadCloser
	sum               hash.Hash
	digest            []byte
}

var encryptedVolumes = map[string]aeaPin{
	"BaseSystem": {
		manifest: "51fd0a532c280a0495d6d129008502bc919b8e08c808918849985c9c5afbf9f7e55348689dab7fa26a1cd9d1ef271060",
		archive:  "37bde71eef3927dded62c70c076d86317b3ce0d98f2d663143a805780173660291105c10fa2cb8ffe309b237dd82dbf5",
	},
	"Cryptex1,SystemOS": {
		manifest: "de54035d09e8396079d113b5f7dd52467d735c69b74ea380b3d0f3a3da074bbe6f1d126220e7464cf88fa2c9e6d3440f",
		archive:  "d1bbe13444d7296d7df83d48f84b3818ac108d7cc9ef309beb4610a4e86a34f6a67bd1976f9eb6694248d700e247ec94",
	},
}

// Fixed ZIP extents in the 26C91 UniversalMac IPSW, after the local
// headers. These are source objects only. Never wrap them in an IMG4.
var restoreVolumes = map[string]volumePart{
	"BaseSystem":         {"022-22616-092.dmg.aea", 51, 1_308_622_848, 1_308_622_848},
	"Cryptex1,AppOS":     {"141-78526-093.dmg", 1_308_622_946, 33_372_814, 52_428_800},
	"Cryptex1,SystemOS":  {"141-78703-092.dmg.aea", 2_298_930_554, 2_415_919_104, 2_415_919_104},
	"Cryptex1,RosettaOS": {"141-78745-091.dmg", 7_063_660_036, 5_587_154_974, 6_545_211_392},
}

func (session *restoreSession) openVolume(name string, part volumePart) (*bootStream, error) {
	manifest, _ := session.media.erase["Manifest"].(dict)
	component, _ := manifest[name].(dict)
	info, _ := component["Info"].(dict)

	digest, _ := component["Digest"].([]byte)
	if info["Path"] != part.path || len(digest) != sha512.Size384 {
		return nil, fmt.Errorf("unexpected 26C91 volume identity for %s", name)
	}

	pin, encrypted := encryptedVolumes[name]
	if encrypted != strings.HasSuffix(part.path, ".aea") {
		return nil, fmt.Errorf("unexpected 26C91 volume format for %s", name)
	}

	if encrypted {
		if part != restoreVolumes[name] || hex.EncodeToString(digest) != pin.manifest {
			return nil, fmt.Errorf("unexpected 26C91 AEA identity for %s", name)
		}

		archive, err := hex.DecodeString(pin.archive)
		if err != nil || len(archive) != sha512.Size384 {
			return nil, fmt.Errorf("invalid AEA archive pin for %s", name)
		}

		digest = archive
	}

	chunk := volumeChunk

	if os.Getenv("MAGO_VOLUME_LEGACY") == "1" {
		chunk = fileChunk
	}

	stream := &bootStream{
		size:      part.size,
		remaining: part.size,
		buffer:    make([]byte, chunk),
		encrypted: encrypted,
		binary:    chunk == volumeChunk,
		started:   time.Now(),
		sum:       sha512.New384(),
		digest:    digest,
	}

	if session.media.source == "apple" {
		stream.prefetch = prefetchExtent(&appleExtent{
			ctx:     session.ctx,
			client:  session.downloadClient(),
			offset:  part.offset,
			end:     part.offset + part.packed,
			retries: 2,
		})

		stream.reader = stream.prefetch
	} else {
		file, err := os.Open(session.media.source)
		if err != nil {
			return nil, err
		}

		stream.file = file
		stream.reader = io.NewSectionReader(file, part.offset, part.packed)
	}

	if part.packed != part.size {
		// Supply ReadByte so flate cannot consume trailing member data silently.
		stream.compressed = bufio.NewReaderSize(stream.reader, volumeChunk)
		stream.inflater = flate.NewReader(stream.compressed)
		stream.reader = stream.inflater
	}

	return stream, nil
}

func (stream *bootStream) close() {
	if stream.inflater != nil {
		stream.inflater.Close()
	}

	if stream.prefetch != nil {
		stream.prefetch.close()
		stream.prefetch = nil
	}

	if stream.file != nil {
		stream.file.Close()
	}
}

func (stream *bootStream) read() ([]byte, error) {
	chunk := stream.buffer[:min(stream.remaining, int64(len(stream.buffer)))]

	_, err := io.ReadFull(stream.reader, chunk)
	if err != nil {
		return nil, err
	}

	if stream.encrypted && stream.remaining == stream.size && !bytes.HasPrefix(chunk, []byte(aeaHeader)) {
		return nil, errors.New("invalid AEA header")
	}

	stream.remaining -= int64(len(chunk))

	if stream.sum == nil {
		return chunk, nil
	}

	stream.sum.Write(chunk)

	if stream.remaining == 0 {
		err = stream.verify()
		if err != nil {
			return nil, err
		}
	}

	return chunk, nil
}

func (stream *bootStream) verify() error {
	var extra [1]byte

	count, err := io.ReadFull(stream.reader, extra[:])
	if count != 0 || !isBareEOF(err) {
		return errors.New("invalid volume length or compressed trailer")
	}

	if stream.compressed != nil {
		_, err = stream.compressed.ReadByte()
		if !isBareEOF(err) {
			return errors.New("trailing or unreadable compressed volume data")
		}
	}

	if bytes.Equal(stream.digest, stream.sum.Sum(nil)) {
		return nil
	}

	if stream.encrypted {
		return errors.New("AEA archive SHA-384 mismatch")
	}

	return errors.New("volume digest mismatch")
}

func (session *restoreSession) closeFile() {
	if session.fileData != nil {
		session.fileData.close()
		session.fileData = nil
	}
}

func (session *restoreSession) nextFileData() (dict, error) {
	stream := session.fileData
	if stream.remaining == 0 {
		if stream.sum != nil {
			elapsed := time.Since(stream.started)
			rate := float64(stream.size) / (1 << 20) / elapsed.Seconds()

			ui.Debug("VMApple | %s verified %d bytes in %s (%.2f MiB/s to queue, AEA=%t)", session.fileName, stream.size, elapsed.Round(time.Millisecond), rate, stream.encrypted)
		}

		session.closeFile()

		return dict{"FileDataDone": true}, nil
	}

	chunk, err := stream.read()
	if err != nil {
		session.closeFile()

		return nil, fmt.Errorf("reading %s: %w", session.fileName, err)
	}

	if stream.sum != nil {
		session.monitor.advance()
	}

	return dict{"FileData": chunk}, nil
}

func bootBytes(data []byte) *bootStream {
	return &bootStream{reader: bytes.NewReader(data), remaining: int64(len(data)), buffer: make([]byte, fileChunk)}
}
