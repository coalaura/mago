package arm64

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/go-compressions/lzfse"

	"github.com/coalaura/mago/internal/host"
)

type restoreTransport func(*http.Request) (*http.Response, error)

type restoreExtentCase struct {
	status  int
	span    string
	body    string
	readErr error
	valid   bool
}

type transportEOF struct{}

func (transportEOF) Error() string {
	return "transport closed"
}

func (transportEOF) Is(target error) bool {
	return target == io.EOF
}

func (transport restoreTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func testIPSW() string {
	source := os.Getenv("MAGO_TEST_IPSW")
	if source == "" || source == "apple" || filepath.IsAbs(source) {
		return source
	}

	// Keep relative fixture paths rooted at the module directory.
	return filepath.Join("..", source)
}

func TestRestoreExtent(t *testing.T) {
	span := fmt.Sprintf("bytes 18-21/%d", ipswSize)
	tests := []restoreExtentCase{
		{http.StatusPartialContent, span, "abcd", nil, true},
		{http.StatusOK, span, "abcd", nil, false},
		{http.StatusPartialContent, span + "0", "abcd", nil, false},
		{http.StatusPartialContent, span, "", nil, false},
		{http.StatusPartialContent, span, "abc", nil, false},
		{http.StatusPartialContent, span, "abcde", nil, false},
		{http.StatusPartialContent, span, "", transportEOF{}, false},
		{http.StatusPartialContent, span, "", fmt.Errorf("transport: %w", io.EOF), false},
		{http.StatusPartialContent, span, "abc", errors.Join(io.EOF, io.ErrClosedPipe), false},
		{http.StatusPartialContent, span, "abcd", fmt.Errorf("transport: %w", io.ErrUnexpectedEOF), false},
		{http.StatusPartialContent, span, "abcd", errors.Join(io.ErrUnexpectedEOF, io.ErrClosedPipe), false},
	}

	for _, test := range tests {
		transport := restoreTransport(func(req *http.Request) (*http.Response, error) {
			if req.Header.Get("Range") != "bytes=18-21" || req.Header.Get("Accept-Encoding") != "identity" {
				t.Fatal(req.Header)
			}

			var body io.Reader = strings.NewReader(test.body)

			if test.readErr != nil {
				body = io.MultiReader(body, iotest.ErrReader(test.readErr))
			}

			return &http.Response{
				StatusCode: test.status,
				Header:     http.Header{"Content-Range": {test.span}},
				Body:       io.NopCloser(body),
			}, nil
		})

		src := &appleExtent{
			ctx:    t.Context(),
			client: &http.Client{Transport: transport},
			offset: 18,
			end:    22,
		}

		got, err := io.ReadAll(src)
		if (err == nil) != test.valid || test.valid && string(got) != test.body {
			t.Fatalf("%+v: %q, %v", test, got, err)
		}

		if test.readErr != nil && !errors.Is(err, test.readErr) {
			t.Fatalf("lost transport error %v: %v", test.readErr, err)
		}

		if test.readErr == nil && len(test.body) < 4 && !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("expected a truncated range, got %v", err)
		}
	}
}

func TestASRRangeRetry(t *testing.T) {
	client := mediaClient()
	span := fmt.Sprintf("%d-%d", osImageOffset, osImageOffset+3)
	calls := 0

	client.Transport = restoreTransport(func(req *http.Request) (*http.Response, error) {
		calls++

		if req.Header.Get("Range") != "bytes="+span {
			t.Fatal("resumed an unverified partial range")
		}

		body := "AEA1"

		if calls == 1 {
			body = "bad"
		}

		return &http.Response{
			StatusCode: http.StatusPartialContent,
			Header:     http.Header{"Content-Range": {fmt.Sprintf("bytes %s/%d", span, ipswSize)}},
			Body:       io.NopCloser(strings.NewReader(body)),
		}, nil
	})

	session := restoreSession{started: true, media: &restoreMedia{source: "apple"}, download: client, ctx: t.Context()}
	request := dict{"MsgType": "DataRequestMsg", "DataType": "RecoveryOSASRImage", "DataPort": uint64(asrPort)}

	_, err := session.handle(request)

	if err != nil || len(session.services) != 1 || session.services[0].image == nil || calls != 2 {
		t.Fatal("ASR retry", err)
	}
}

func TestRestoreExtraction(t *testing.T) {
	kinds := []string{"rtsc", "rdsk", "krnl", "dtre"}
	failures := []string{"im4p", "raw", "size", "truncated"}

	for _, kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			raw := []byte("test payload")
			packed := restoreContainer(t, kind, raw)
			compressed := deflateRestore(t, packed)
			part := restorePart{
				kind:     kind,
				size:     int64(len(raw)),
				packed:   int64(len(packed)),
				hash:     host.Digest(raw),
				im4pHash: host.Digest(packed),
			}

			dir := t.TempDir()
			path := filepath.Join(dir, kind)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			err := part.extract(ctx, path, bytes.NewReader(compressed))
			if err == nil {
				t.Fatal("accepted cancelled transfer")
			}

			err = part.extract(t.Context(), path, bytes.NewReader(compressed))
			if err != nil {
				t.Fatal(err)
			}

			for _, bad := range failures {
				broken := part
				data := compressed

				switch bad {
				case "im4p":
					broken.im4pHash = ""
				case "raw":
					broken.hash = ""
				case "size":
					broken.size--
				case "truncated":
					data = data[:len(data)/2]
				}

				err = broken.extract(t.Context(), path, bytes.NewReader(data))
				if err == nil {
					t.Fatalf("accepted %s", bad)
				}
			}

			got, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(got, raw) {
				t.Fatalf("cache changed: %q %v", got, err)
			}

			files, err := os.ReadDir(dir)
			if err != nil || len(files) != 1 {
				t.Fatalf("unexpected files: %v %v", files, err)
			}
		})
	}
}

func TestWrongRestoreImage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.ipsw")

	err := os.WriteFile(path, []byte("not an IPSW"), 0600)
	if err != nil {
		t.Fatal(err)
	}

	_, err = prepareRestore(t.Context(), path)
	if err == nil || !strings.Contains(err.Error(), IPSWBuild) {
		t.Fatalf("wrong build: %v", err)
	}
}

func restoreContainer(t *testing.T, kind string, raw []byte) []byte {
	t.Helper()

	if kind == "rdsk" {
		// Match the four-byte DER lengths in the streamed ramdisk.
		packed := make([]byte, 0, 27+len(raw))
		packed = append(packed, 0x30, 0x84)
		packed = binary.BigEndian.AppendUint32(packed, uint32(21+len(raw)))
		packed = append(packed, "\x16\x04IM4P\x16\x04rdsk\x16\x010\x04\x84"...)
		packed = binary.BigEndian.AppendUint32(packed, uint32(len(raw)))

		return append(packed, raw...)
	}

	payload := raw

	if kind == "krnl" || kind == "dtre" {
		compressed, err := lzfse.Compress(raw)
		if err != nil {
			t.Fatal(err)
		}

		payload = compressed
	}

	packed, err := asn1.Marshal(im4p{"IM4P", kind, "1", payload})
	if err != nil {
		t.Fatal(err)
	}

	return packed
}

func deflateRestore(t *testing.T, packed []byte) []byte {
	t.Helper()

	var buffer bytes.Buffer

	writer, err := flate.NewWriter(&buffer, flate.BestSpeed)
	if err != nil {
		t.Fatal(err)
	}

	_, err = writer.Write(packed)
	if err != nil {
		t.Fatal(err)
	}

	err = writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	return buffer.Bytes()
}
