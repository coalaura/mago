package main

import (
	"bytes"
	"compress/flate"
	"crypto/sha512"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
)

const fileChunk = 8192

type volumePart struct {
	path                 string
	offset, packed, size int64
}

// One transfer per control stream. Small objects have already passed
// verification. For a volume, verify the stream before the final chunk
// and FileDataDone. The mux encodes each chunk before asking for another.
type bootStream struct {
	reader    io.Reader
	remaining int64
	buffer    [fileChunk]byte
	file      *os.File
	inflater  io.ReadCloser
	sum       hash.Hash
	digest    []byte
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

	stream := &bootStream{remaining: part.size, sum: sha512.New384(), digest: digest}

	if session.media.source == "apple" {
		stream.reader = &appleExtent{
			ctx:     session.ctx,
			client:  session.downloadClient(),
			offset:  part.offset,
			end:     part.offset + part.packed,
			retries: 2,
		}
	} else {
		file, err := os.Open(session.media.source)
		if err != nil {
			return nil, err
		}

		stream.file = file
		stream.reader = io.NewSectionReader(file, part.offset, part.packed)
	}

	if part.packed != part.size {
		stream.inflater = flate.NewReader(stream.reader)
		stream.reader = stream.inflater
	}

	return stream, nil
}

func (stream *bootStream) close() {
	if stream.inflater != nil {
		stream.inflater.Close()
	}

	if stream.file != nil {
		stream.file.Close()
	}
}

func (stream *bootStream) read() ([]byte, error) {
	chunk := stream.buffer[:min(stream.remaining, fileChunk)]

	_, err := io.ReadFull(stream.reader, chunk)
	if err != nil {
		return nil, err
	}

	stream.remaining -= int64(len(chunk))

	if stream.sum == nil {
		return chunk, nil
	}

	stream.sum.Write(chunk)

	if stream.remaining != 0 {
		return chunk, nil
	}

	var extra [1]byte

	count, err := io.ReadFull(stream.reader, extra[:])
	if count != 0 || !isBareEOF(err) {
		return nil, errors.New("invalid volume length or compressed trailer")
	}

	if !bytes.Equal(stream.digest, stream.sum.Sum(nil)) {
		return nil, errors.New("volume digest mismatch")
	}

	return chunk, nil
}

func (session *restoreSession) closeFile() {
	if session.fileData != nil {
		session.fileData.close()
		session.fileData = nil
	}
}

func (session *restoreSession) nextFileData() (dict, error) {
	if session.fileData.remaining == 0 {
		session.closeFile()

		return dict{"FileDataDone": true}, nil
	}

	chunk, err := session.fileData.read()
	if err != nil {
		session.closeFile()

		return nil, fmt.Errorf("reading %s: %w", session.fileName, err)
	}

	return dict{"FileData": chunk}, nil
}

func bootBytes(data []byte) *bootStream {
	return &bootStream{reader: bytes.NewReader(data), remaining: int64(len(data))}
}
