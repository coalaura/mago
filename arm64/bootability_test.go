package arm64

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/coalaura/mago/internal/host"
)

// Derived independently from Python zipfile, UTC timestamps and ODC fields.
const bootWireSHA = "5ad28b22c9efae25e650f19fc00bc910b16a6c2ae78461d6854e959e275bb3e3"

func TestBootabilityCPIO(t *testing.T) {
	roots := []string{"BootabilityBundle", "BootabilityBundleV2"}
	invalid := []string{"../outside", "A/x", "TRAILER!!!", "/abs", "a\\b"}

	for _, root := range roots {
		t.Run(root, func(t *testing.T) {
			archive := bootTestArchive(t, root)

			wire, err := bootCPIO(archive)
			if err != nil {
				t.Fatal(err)
			}

			// Independent, literal ODC records. Odd sizes must not insert padding.
			want := "0707070000000000010407550000000000000000010000000000000000100000200000000000A\x00" +
				"0707070000000000021007550000000000000000010000000000000000100000400000000003A/x\x00odd" +
				"0707070000000000031207550000000000000000010000000000000000100001000000000001Current\x00A" +
				"0707070000000000041006440000000000000000010000000000000000100002700000000005Bootability.trustcache\x00trust" +
				"0707070000000000000000000000000000000000010000000000000000000001300000000000TRAILER!!!\x00"

			if string(wire) != want {
				t.Fatalf("unexpected CPIO %q", wire)
			}

			for _, bad := range invalid {
				archive.File[3].Name = root + "/Restore/Bootability/" + bad

				_, err := bootCPIO(archive)
				if err == nil {
					t.Fatalf("accepted %q", bad)
				}
			}
		})
	}
}

func TestBootabilityPort(t *testing.T) {
	session := restoreSession{started: true, media: &restoreMedia{source: "apple"}, ctx: t.Context(), download: mediaClient()}

	session.download.Transport = restoreTransport(func(req *http.Request) (*http.Response, error) {
		span := fmt.Sprintf("%d-%d", bootStart, bootEnd-1)
		if req.URL.String() != ipswURL || req.Header.Get("Range") != "bytes="+span {
			t.Fatal("unexpected range")
		}

		return &http.Response{
			StatusCode: http.StatusPartialContent,
			Header:     http.Header{"Content-Range": {fmt.Sprintf("bytes %s/%d", span, ipswSize)}},
			Body:       io.NopCloser(bytes.NewReader(make([]byte, bootEnd-bootStart))),
		}, nil
	})

	ports := []any{nil, uint64(0), uint64(restorePort), uint64(65536), "49159", uint64(49159)}

	for _, port := range ports {
		// Only a valid port should reach verification of the corrupt range.
		valid := port == uint64(49159)

		_, err := session.handle(dict{"MsgType": "DataRequestMsg", "DataType": "BootabilityBundle", "DataPort": port})
		if err == nil || len(session.services) != 0 || strings.Contains(err.Error(), "SHA-256") != valid {
			t.Fatalf("port %v: %v", port, err)
		}
	}
}

func TestBootabilityClose(t *testing.T) {
	session := restoreSession{started: true}
	mux := restoreMux{replyPort: 49159, bundle: "BootabilityBundle", connected: true, sent: 101, acknowledged: 1}
	session.addService(&mux)

	_, err := session.handle(dict{"MsgType": "StatusMsg", "Status": uint64(0)})
	if err == nil || session.finished {
		t.Fatal("accepted final status before bootability acknowledgement")
	}

	err = mux.reset(muxRST, 0, 100, nil, &session)
	if err == nil || mux.closed {
		t.Fatal("accepted premature close")
	}

	err = mux.reset(muxRST, 0, 101, nil, &session)
	if err != nil || !mux.closed || session.assetAcked != 0 {
		t.Fatalf("final acknowledgement on close: %v", err)
	}
}

func TestBootabilityRanges26C91(t *testing.T) {
	source := testIPSW()
	if source == "" || source == "apple" {
		t.Skip("set MAGO_TEST_IPSW to a local 26C91 IPSW for range replay")
	}

	file, err := os.Open(source)
	if err != nil {
		t.Fatal(err)
	}

	defer file.Close()

	session := restoreSession{media: &restoreMedia{source: "apple"}, ctx: t.Context(), download: mediaClient()}
	corruptions := []bool{false, true}

	for _, corrupt := range corruptions {
		ranges := [][2]int64{{bootStart, bootEnd}, {bootDirectoryStart, ipswSize}}

		session.download.Transport = restoreTransport(func(req *http.Request) (*http.Response, error) {
			if len(ranges) == 0 {
				t.Fatal("extra network read")
			}

			start := ranges[0][0]
			end := ranges[0][1]
			ranges = ranges[1:]

			span := fmt.Sprintf("%d-%d", start, end-1)
			if req.URL.String() != ipswURL || req.Header.Get("Range") != "bytes="+span || req.Header.Get("Accept-Encoding") != "identity" {
				t.Fatal("wrong media request")
			}

			var data io.Reader = io.NewSectionReader(file, start, end-start)

			if corrupt && start == bootDirectoryStart {
				data = bytes.NewReader(make([]byte, end-start))
			}

			return &http.Response{
				StatusCode: http.StatusPartialContent,
				Header:     http.Header{"Content-Range": {fmt.Sprintf("bytes %s/%d", span, ipswSize)}},
				Body:       io.NopCloser(data),
			}, nil
		})

		data, err := session.bootability()

		if len(ranges) != 0 {
			t.Fatalf("missing range request: %v", err)
		}

		if corrupt {
			if err == nil || !strings.Contains(err.Error(), "SHA-256") || data != nil {
				t.Fatalf("corrupt central directory: %v", err)
			}
		} else if err != nil || host.Digest(data) != bootWireSHA {
			t.Fatalf("unexpected range replay: %v", err)
		}
	}
}

func TestBootability26C91(t *testing.T) {
	source := testIPSW()
	if source == "" {
		t.Skip("set MAGO_TEST_IPSW to a 26C91 IPSW path or apple")
	}

	kinds := []string{"BootabilityBundle", "BootabilityBundleV2"}

	for _, kind := range kinds {
		session := restoreSession{started: true, media: &restoreMedia{source: source}, ctx: t.Context()}
		link := restoreLink{control: restoreMux{connected: true, tx: 65534}, nextPort: restoreLocal}
		req := dict{"MsgType": "DataRequestMsg", "DataType": kind, "DataPort": uint64(49159)}
		exchangeRestore(t, &link, &session, &link.control, muxACK, restoreFrame(t, req))

		mux := session.listener(49159)
		if mux == nil || mux.serviceName() != kind || mux.local == 0 || len(link.control.outgoing) != 0 {
			t.Fatal("wrong service")
		}

		_, err := session.handle(req)
		if err == nil {
			t.Fatal("duplicate port")
		}

		sum := sha256.New()

		for round := 0; !mux.closed; round++ {
			if round > 100 {
				t.Fatal("transfer stalled")
			}

			flags := byte(muxACK)

			if round == 0 {
				flags |= muxSYN
			}

			for _, packet := range exchangeRestore(t, &link, &session, mux, flags, nil) {
				sum.Write(packet[muxHeader:])
			}
		}

		hash := fmt.Sprintf("%x", sum.Sum(nil))
		if hash != bootWireSHA || mux.acknowledged != 6_085_555+1 || len(session.services) != 0 || session.assetAcked != 0 {
			t.Fatalf("wrong bundle stream %s, ack=%d", hash, mux.acknowledged)
		}
	}
}

func bootTestArchive(t *testing.T, root string) *zip.Reader {
	t.Helper()

	var buffer bytes.Buffer

	writer := zip.NewWriter(&buffer)

	add := func(name string, mode fs.FileMode, data string) {
		t.Helper()

		header := &zip.FileHeader{Name: root + "/Restore/" + name, Modified: time.Unix(1, 0)}
		header.SetMode(mode)

		member, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}

		_, err = io.WriteString(member, data)
		if err != nil {
			t.Fatal(err)
		}
	}

	add("Bootability/", fs.ModeDir|0o755, "")
	add("Bootability/A/", fs.ModeDir|0o755, "")
	add("Bootability/A/x", 0o755, "odd")
	add("Bootability/Current", fs.ModeSymlink|0o755, "A")
	add("Firmware/Bootability.dmg.trustcache", 0o644, "trust")
	add("BuildManifest.plist", 0o444, "ignored")

	err := writer.Close()
	if err != nil {
		t.Fatal(err)
	}

	archive, err := zip.NewReader(bytes.NewReader(buffer.Bytes()), int64(buffer.Len()))
	if err != nil {
		t.Fatal(err)
	}

	return archive
}
