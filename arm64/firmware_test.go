package arm64

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-compressions/lzfse"

	"github.com/coalaura/mago/internal/host"
)

type firmwareRangeCase struct {
	status int
	header string
	size   int
}

func TestFirmwareRangeRejected(t *testing.T) {
	header := "bytes 5349700747-5350560594/14790601661"
	data := make([]byte, extentSize+12)
	tests := []firmwareRangeCase{
		{http.StatusOK, "", 0},
		{http.StatusPartialContent, "bytes 0-1/2", 0},
		{http.StatusPartialContent, header, 1},
		{http.StatusPartialContent, header, extentSize},
		{http.StatusPartialContent, header, len(data)},
	}

	for _, test := range tests {
		input := bytes.NewReader(data)
		response := &http.Response{
			StatusCode: test.status,
			Header:     make(http.Header),
			Body:       io.NopCloser(io.LimitReader(input, int64(test.size))),
		}

		response.Header.Set("Content-Range", test.header)

		_, err := readFirmwareRange(response)
		if err == nil {
			t.Fatalf("accepted invalid range %+v", test)
		}

		if len(data)-input.Len() > extentSize+1 {
			t.Fatal("oversized response overread")
		}
	}
}

func TestDecodeFirmwareFork(t *testing.T) {
	want := make([]byte, firmwareSize)
	fork := make([]byte, 20, firmwareSize)
	binary.LittleEndian.PutUint32(fork, 20)

	for index := range 4 {
		start := index * 65536
		chunk := want[start:min(start+65536, len(want))]
		chunk[0] = byte(index + 1)
		fork = append(fork, lzfse.CompressLZVN(chunk)...)
		binary.LittleEndian.PutUint32(fork[4*(index+1):], uint32(len(fork)))
	}

	raw, err := decodeFirmwareFork(fork)
	if err != nil {
		t.Fatal(err)
	}

	if !bytes.Equal(raw, want) {
		t.Fatal("decoded firmware does not match the original chunks")
	}
}

func TestFirmwareForkRejected(t *testing.T) {
	oversize := make([]byte, 20)
	oversize[0] = 20
	oversize[4] = 21
	forks := [][]byte{nil, make([]byte, 20), oversize}

	for _, fork := range forks {
		_, err := decodeFirmwareFork(fork)
		if err == nil {
			t.Fatal("accepted corrupt fork")
		}
	}
}

func TestFirmwareIdentityAndDisks(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("MAGO_CACHE", t.TempDir())
	writeFixture(t, "ROM.bin", []byte{0, 0, 0, 0})

	prepare := func() string {
		t.Helper()

		path, err := prepareFirmware(t.Context(), "ROM.bin")
		if err != nil || path != "ROM.bin" {
			t.Fatalf("%q %v", path, err)
		}

		identity, err := os.ReadFile(filepath.Join(firmwareDir(), "ecid"))
		if err != nil || len(identity) != 17 {
			t.Fatalf("invalid ECID %q %v", identity, err)
		}

		return string(identity)
	}

	identity := prepare()
	aux := filepath.Join(firmwareDir(), "aux.img")

	info, err := os.Stat(aux)
	if err != nil || info.Size() != 32<<20 {
		t.Fatalf("AUX size %v %v", info, err)
	}

	writeFixture(t, aux, []byte("existing"))

	if identity != prepare() {
		t.Fatal("identity changed")
	}

	raw, err := os.ReadFile(aux)
	if err != nil || string(raw) != "existing" {
		t.Fatal("overwrote user image")
	}
}

func TestInvalidFirmwareSource(t *testing.T) {
	t.Chdir(t.TempDir())
	t.Setenv("MAGO_CACHE", t.TempDir())

	writeFixture(t, filepath.Join(host.CacheDir(), firmwareName), make([]byte, firmwareSize))

	_, err := prepareFirmware(t.Context(), "apple")
	if err == nil {
		t.Fatal("corrupt cached firmware accepted")
	}

	_, err = prepareFirmware(t.Context(), filepath.Join(firmwareDir(), "aux.img.missing"))
	if err == nil {
		t.Fatal("missing firmware accepted")
	}
}

func writeFixture(t *testing.T, path string, data []byte) {
	t.Helper()

	err := host.WriteFile(path, data)
	if err != nil {
		t.Fatal(err)
	}
}
