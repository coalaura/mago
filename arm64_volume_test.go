package main

import (
	"bytes"
	"compress/flate"
	"crypto/sha512"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

const testVolumeName = "Cryptex1,AppOS"

func TestSourceVolume(t *testing.T) {
	raw := bytes.Repeat([]byte("volume"), 3*fileChunk+1)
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

	modes := [...]string{"stored", "deflated", "remote", "short", "oversized", "corrupt", "cancel"}

	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			session, _ := testSigningSession(t, firmwareNonces{})
			defer session.closeServices()

			data := packed.Bytes()

			if mode == "stored" {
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

			invalid := mode == "short" || mode == "oversized" || mode == "corrupt"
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
			t.Fatal("unexpected volume source")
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
