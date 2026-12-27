package main

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"howett.net/plist"
)

const (
	testVolumeName = "Cryptex1,AppOS"
	testAEAName    = "BaseSystem"
)

func TestSourceVolume(t *testing.T) {
	raw := bytes.Repeat([]byte("volume"), 3*volumeChunk+1)
	digest := sha512.Sum384(raw)

	var packed bytes.Buffer

	writer, err := flate.NewWriter(&packed, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}

	_, err = writer.Write(raw)
	if err != nil {
		t.Fatal(err)
	}

	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	modes := [...]string{"stored", "deflated", "remote", "short", "oversized", "corrupt", "trailing", "cancel"}

	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			session, _ := testSigningSession(t, firmwareNonces{})
			defer session.closeServices()

			data := packed.Bytes()

			switch mode {
			case "trailing":
				data = append(bytes.Clone(data), 0)
			case "stored":
				data = raw
			}

			part := volumePart{"fixture.dmg", 19, int64(len(data)), int64(len(raw))}
			sum := digest

			switch mode {
			case "short":
				part.size++
			case "oversized":
				part.size--
			case "corrupt":
				sum[0] ^= 1
			}

			session.media.erase["Manifest"].(dict)[testVolumeName] = dict{"Info": dict{"Path": part.path}, "Digest": sum[:]}

			setVolumeSource(t, session, part, data, mode == "remote")

			_, err := session.openVolume(testVolumeName, restoreVolumes[testVolumeName])
			if err == nil {
				t.Fatal("accepted mismatched volume identity")
			}

			stream, err := session.openVolume(testVolumeName, part)
			if err != nil {
				t.Fatal(err)
			}

			session.fileData = stream
			session.fileName = testVolumeName

			if mode == "cancel" {
				session.closeServices()

				_, err = stream.file.Stat()
				if err == nil || session.fileData != nil {
					t.Fatal("volume left open")
				}

				return
			}

			invalid := mode == "short" || mode == "oversized" || mode == "corrupt" || mode == "trailing"

			checkVolumeTransfer(t, session, raw, invalid)
		})
	}
}

func setVolumeSource(t *testing.T, session *restoreSession, part volumePart, data []byte, remote bool) {
	t.Helper()

	if !remote {
		session.media.source = filepath.Join(t.TempDir(), "fixture.ipsw")

		image := make([]byte, part.offset, part.offset+part.packed)

		err := os.WriteFile(session.media.source, append(image, data...), 0600)
		if err != nil {
			t.Fatal(err)
		}

		return
	}

	transport := restoreTransport(func(req *http.Request) (*http.Response, error) {
		span := fmt.Sprintf("%d-%d", part.offset, part.offset+part.packed-1)
		if req.URL.String() != ipswURL || req.Header.Get("Range") != "bytes="+span {
			return nil, fmt.Errorf("unexpected volume source")
		}

		return &http.Response{
			StatusCode: http.StatusPartialContent,
			Header:     http.Header{"Content-Range": {fmt.Sprintf("bytes %s/%d", span, ipswSize)}},
			Body:       io.NopCloser(bytes.NewReader(data)),
		}, nil
	})

	session.media.source = "apple"
	session.download = &http.Client{Transport: transport}
}

func checkVolumeTransfer(t *testing.T, session *restoreSession, raw []byte, invalid bool) {
	t.Helper()

	data := make([]byte, 0, len(raw))

	for session.fileData != nil {
		message, err := session.nextFileData()
		if err != nil {
			if invalid && message == nil && session.fileData == nil {
				return
			}

			t.Fatal(err)
		}

		if message["FileDataDone"] == true {
			if invalid || !bytes.Equal(data, raw) {
				t.Fatal("prematurely completed volume")
			}

			return
		}

		data = append(data, message["FileData"].([]byte)...)
	}

	t.Fatal("missing terminal frame")
}

// Opt in with a local 26C91 IPSW. Compare ZIP directory metadata, independent
// ZIP extraction (including CRC), verified manifest and the actual stream.
func TestEncryptedVolumeMedia(t *testing.T) {
	source := os.Getenv("MAGO_TEST_IPSW")
	if source == "" {
		t.Skip("set MAGO_TEST_IPSW to the 26C91 IPSW")
	}

	media, err := loadRestoreMedia(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}

	archive, err := zip.OpenReader(source)
	if err != nil {
		t.Fatal(err)
	}

	defer archive.Close()

	names := [...]string{"Cryptex1,SystemOS", testAEAName, testVolumeName}

	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			part := restoreVolumes[name]
			entry := volumeEntry(t, archive, part)

			zipData, err := entry.Open()
			if err != nil {
				t.Fatal(err)
			}

			defer zipData.Close()

			session := restoreSession{ctx: t.Context(), media: media, fileName: name}

			stream, err := session.openVolume(name, part)
			if err != nil {
				t.Fatal(err)
			}

			session.fileData = stream
			defer session.closeFile()

			compareVolumeStream(t, &session, zipData, part.size)
			t.Logf("verified %d bytes, ZIP CRC32 %08x", part.size, entry.CRC32)
		})
	}
}

func volumeEntry(t *testing.T, archive *zip.ReadCloser, part volumePart) *zip.File {
	t.Helper()

	var entry *zip.File

	for _, file := range archive.File {
		if file.Name != part.path {
			continue
		}

		if entry != nil {
			t.Fatal("duplicate ZIP entry")
		}

		entry = file
	}

	if entry == nil {
		t.Fatal("missing ZIP entry")
	}

	offset, err := entry.DataOffset()
	if err != nil || offset != part.offset || int64(entry.CompressedSize64) != part.packed || int64(entry.UncompressedSize64) != part.size {
		t.Fatal("incorrect volume extent", err)
	}

	return entry
}

func compareVolumeStream(t *testing.T, session *restoreSession, zipData io.Reader, size int64) {
	t.Helper()

	var total int64

	buffer := make([]byte, volumeChunk)

	for {
		message, err := session.nextFileData()
		if err != nil {
			t.Fatal(err)
		}

		if message["FileDataDone"] == true {
			break
		}

		data := message["FileData"].([]byte)
		expected := buffer[:len(data)]

		_, err = io.ReadFull(zipData, expected)
		if err != nil || !bytes.Equal(data, expected) {
			t.Fatalf("ZIP disagreement at %d: %v", total, err)
		}

		total += int64(len(data))
	}

	count, err := zipData.Read(buffer)
	if count != 0 || !isBareEOF(err) || total != size {
		t.Fatalf("bad ZIP trailer or length %d: %v", total, err)
	}
}

func TestAEAIdentityAndCorruption(t *testing.T) {
	t.Setenv("MAGO_VOLUME_LEGACY", "0")

	headers := [...]string{"AEA1", "AEA0"}

	for name, pin := range encryptedVolumes {
		part := restoreVolumes[name]

		manifest, err := hex.DecodeString(pin.manifest)
		if err != nil {
			t.Fatal(err)
		}

		component := dict{"Info": dict{"Path": part.path}, "Digest": manifest}
		media := &restoreMedia{
			erase:  dict{"Manifest": dict{name: component}},
			source: filepath.Join(t.TempDir(), "test.ipsw"),
		}

		session := restoreSession{media: media}

		err = os.WriteFile(media.source, nil, 0600)
		if err != nil {
			t.Fatal(err)
		}

		manifest[0] ^= 1

		stream, err := session.openVolume(name, part)
		if err == nil {
			stream.close()
			t.Fatal("accepted altered manifest")
		}

		manifest[0] ^= 1

		for _, header := range headers {
			stream, err = session.openVolume(name, part)
			if err != nil {
				t.Fatal(err)
			}

			session.fileData = stream

			if hex.EncodeToString(stream.digest) != pin.archive || bytes.Equal(stream.digest, manifest) {
				session.closeFile()
				t.Fatal("wrong hashing layer")
			}

			checkCorruptVolume(t, &session, header)
		}
	}
}

func checkCorruptVolume(t *testing.T, session *restoreSession, header string) {
	t.Helper()
	defer session.closeFile()

	data := make([]byte, len(header)+volumeChunk+8)
	copy(data, header)

	sum := sha512.Sum384(data)
	stream := session.fileData
	stream.digest = sum[:]
	stream.reader = bytes.NewReader(data)
	stream.size = int64(len(data))
	stream.remaining = stream.size

	if header == "AEA1" {
		// A single corrupt byte in the last frame must prevent completion.
		data[len(data)-1] ^= 1

		message, err := session.nextFileData()
		if err != nil || message["FileData"] == nil {
			t.Fatal(err)
		}
	}

	message, err := session.nextFileData()
	if err == nil || message != nil || session.fileData != nil {
		t.Fatal("released corrupt data or terminal frame")
	}
}

func TestVolumeChunkRequest(t *testing.T) {
	t.Setenv("MAGO_VOLUME_LEGACY", "0")

	part := restoreVolumes[testAEAName]

	digest, err := hex.DecodeString(encryptedVolumes[testAEAName].manifest)
	if err != nil {
		t.Fatal(err)
	}

	session, _ := testSigningSession(t, firmwareNonces{})
	defer session.closeServices()

	session.media.erase["Manifest"].(dict)[testAEAName] = dict{"Info": dict{"Path": part.path}, "Digest": digest}
	session.media.source = filepath.Join(t.TempDir(), "volume.ipsw")

	data := make([]byte, part.offset+volumeChunk)
	copy(data[part.offset:], "AEA1")

	err = os.WriteFile(session.media.source, data, 0600)
	if err != nil {
		t.Fatal(err)
	}

	requests := [...]uint64{1, 4096, 0, 2 * volumeChunk}

	for _, requested := range requests {
		args := dict{"ImageName": testAEAName, "DataChunkSize": requested}
		message, err := session.bootObject("SourceBootObjectV5", args)

		if requested == 1 {
			if err == nil || session.fileData != nil {
				t.Fatal("accepted a partial AEA header")
			}

			continue
		}

		want := uint64(volumeChunk)

		if requested > 0 && requested < want {
			want = requested
		}

		expected := data[part.offset : part.offset+int64(want)]
		if err != nil || !bytes.Equal(message["FileData"].([]byte), expected) {
			t.Fatalf("incorrect first chunk for %d: %v", requested, err)
		}

		session.closeFile()
	}
}

func TestVolumeWire(t *testing.T) {
	data := bytes.Repeat([]byte{0x00, 0x71, 0xff}, volumeChunk+13)
	sum := sha512.Sum384(data)
	part := volumePart{"fixture.dmg", 0, int64(len(data)), int64(len(data))}
	modes := [...]string{"0", "1"}

	for _, legacy := range modes {
		t.Run("legacy="+legacy, func(t *testing.T) {
			t.Setenv("MAGO_VOLUME_LEGACY", legacy)

			session, _ := testSigningSession(t, firmwareNonces{})
			defer session.closeServices()

			session.media.erase["Manifest"].(dict)[testVolumeName] = dict{"Info": dict{"Path": part.path}, "Digest": sum[:]}
			setVolumeSource(t, session, part, data, false)

			stream, err := session.openVolume(testVolumeName, part)
			if err != nil {
				t.Fatal(err)
			}

			session.fileName = testVolumeName
			session.fileData = stream

			wire := make([]byte, 0, len(data))
			mux := restoreMux{connected: true, sent: 0xffff8000, acknowledged: 0xffff8000}

			for session.fileData != nil || len(mux.outgoing) > 0 {
				frame := deviceTCP(muxACK, 0, mux.sent, nil)
				binary.BigEndian.PutUint16(frame[30:], 16)

				packets, err := mux.accept(frame, session)
				if err != nil || len(packets) != 1 || len(packets[0]) > muxHeader+4096 {
					t.Fatal("invalid window", err)
				}

				wire = append(wire, packets[0][muxHeader:]...)
			}

			checkVolumeWire(t, wire, data, legacy == "1")
		})
	}
}

func checkVolumeWire(t *testing.T, wire, data []byte, legacy bool) {
	t.Helper()

	want := plist.BinaryFormat
	limit := volumeChunk

	if legacy {
		want = plist.XMLFormat
		limit = fileChunk
	}

	for len(wire) > 0 {
		var message dict

		length := binary.BigEndian.Uint32(wire)

		format, err := plist.Unmarshal(wire[4:4+length], &message)
		if err != nil {
			t.Fatal(err)
		}

		wire = wire[4+length:]

		if message["FileDataDone"] == true {
			if format != plist.XMLFormat || len(wire) != 0 || len(data) != 0 {
				t.Fatal("bad trailer or payload")
			}

			return
		}

		chunk := message["FileData"].([]byte)
		if format != want || len(chunk) != min(limit, len(data)) || len(wire) == 0 {
			t.Fatal("invalid framing")
		}

		if !bytes.Equal(chunk, data[:len(chunk)]) {
			t.Fatal("incorrect volume payload")
		}

		data = data[len(chunk):]
	}

	t.Fatal("missing terminal frame")
}

func BenchmarkVolumeFraming(b *testing.B) {
	sizes := [...]int{fileChunk, volumeChunk}

	for _, size := range sizes {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			data := make([]byte, size)
			session := restoreSession{fileData: &bootStream{binary: size == volumeChunk}}
			mux := restoreMux{}

			b.SetBytes(int64(size))
			b.ReportAllocs()

			for b.Loop() {
				mux.outgoing = mux.outgoing[:0]

				err := mux.queueReply(dict{"FileData": data}, &session)
				if err != nil {
					b.Fatal(err)
				}
			}

			b.ReportMetric(float64(len(mux.outgoing))/float64(size), "wire/B")
		})
	}
}
