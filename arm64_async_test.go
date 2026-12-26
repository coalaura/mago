package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"howett.net/plist"
)

const secondAssetURL = restoreAssetBase + "other_asset_123456"

func TestRestoreAsyncCapabilities(t *testing.T) {
	session := restoreSession{serial: "VM0123456789", media: testRestoreMedia(t)}

	reply, err := session.handle(queryResponse())
	if err != nil {
		t.Fatal(err)
	}

	opts := reply["RestoreOptions"].(dict)

	messages := opts["SupportedMessageTypes"].(dict)
	if messages["AsyncDataRequestMsg"] != true || messages["AsyncWait"] != true || messages["DataRequestMsg"] != false {
		t.Fatal("invalid restore messages")
	}

	expected := dict{
		"BasebandData":               false,
		"RecoveryOSASRImage":         false,
		"StreamedImageDecryptionKey": false,
		"SystemImageData":            false,
		"URLAsset":                   true,
	}

	if !maps.Equal(opts["SupportedAsyncDataTypes"].(dict), expected) {
		t.Fatal("incorrect async data types")
	}

	reply, err = session.handle(dict{"MsgType": "AsyncWait"})
	if err != nil || reply != nil || session.finished {
		t.Fatal("wait with no outstanding requests", err)
	}
}

func TestRestoreAsyncServices(t *testing.T) {
	session := restoreSession{
		started:  true,
		ctx:      t.Context(),
		download: mediaClient(),
		media:    &restoreMedia{source: "apple"},
	}

	defer session.closeServices()

	// Keep the first URLAsset pending while the second one and the ASR
	// payload drain. All three ports must share the USB sequence space.
	wait := make(chan struct{})
	started := make(chan struct{})
	first := asyncAssetRequest(testAssetPort)
	second := asyncAssetRequest(testAssetPort + 1)
	second["Arguments"].(dict)["RequestURL"] = secondAssetURL

	session.download.Transport = restoreTransport(func(req *http.Request) (*http.Response, error) {
		response := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header)}

		var body string

		switch req.URL.String() {
		case ipswURL:
			body = "AEA1"

			response.StatusCode = http.StatusPartialContent
			response.Header.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", osImageOffset, osImageOffset+3, ipswSize))
		case restoreAssetBase + testAssetID:
			close(started)

			select {
			case <-wait:
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}

			body = "first"
		case secondAssetURL:
			body = "second"
		default:
			return nil, errors.New("unexpected request")
		}

		response.ContentLength = int64(len(body))
		response.Body = io.NopCloser(strings.NewReader(body))

		return response, nil
	})

	link := restoreLink{control: restoreMux{connected: true, tx: 65534}, nextPort: restoreLocal}

	send := func(mux *restoreMux, flags byte, data []byte) []byte {
		t.Helper()

		packets := exchangeRestore(t, &link, &session, mux, flags, data)

		var wire []byte

		for _, packet := range packets {
			wire = append(wire, packet[muxHeader:]...)
		}

		return wire
	}

	image := dict{"MsgType": "AsyncDataRequestMsg", "DataType": "RecoveryOSASRImage", "DataPort": uint64(asrPort)}
	notice := restoreFrame(t, dict{"MsgType": "AsyncWait"})

	frames := [][]byte{
		restoreFrame(t, image),
		restoreFrame(t, first),
		restoreFrame(t, second),
		notice,
	}

	wire := send(&link.control, muxACK, bytes.Join(frames, nil))
	if len(wire) != 0 || len(session.services) != 3 || session.asyncRequests != 3 || session.asyncWaits != 1 {
		t.Fatal("expected three separate services and no control response")
	}

	stream := session.services[0]
	slow := session.services[1]
	fast := session.services[2]

	if stream.local != restoreLocal+1 || slow.local != restoreLocal+2 || fast.local != restoreLocal+3 {
		t.Fatal("incorrect service assignment")
	}

	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("asset fetch did not start")
	}

	wire = send(fast, muxSYN|muxACK, nil)
	checkAssetReply(t, wire, []byte("second"), plist.BinaryFormat)

	if session.pendingServices() != 3 {
		t.Fatal("counted unacknowledged asset as complete")
	}

	send(fast, muxACK, nil)
	send(fast, muxFIN|muxACK, nil)

	stream.image.size = 4
	send(stream, muxSYN|muxACK, nil)

	commands := [...]string{"Initiate", "Payload"}

	for _, command := range commands {
		data, err := plist.Marshal(dict{"Command": command}, plist.XMLFormat)
		if err != nil {
			t.Fatal(err)
		}

		wire = send(stream, muxACK, data)
	}

	if string(wire) != "AEA1" {
		t.Fatal("wrong ASR payload")
	}

	send(stream, muxACK, nil)
	send(stream, muxFIN|muxACK, nil)

	wire = send(&link.control, muxACK, notice)
	if len(wire) != 0 || session.asyncWaits != 2 || session.pendingServices() != 1 || session.services[0] != slow || session.finished {
		t.Fatal("wait disturbed pending transfer")
	}

	final := dict{"MsgType": "StatusMsg", "Status": uint64(0)}

	reply, err := session.handle(final)
	if err == nil || reply != nil || session.finished {
		t.Fatal("accepted success with outstanding transfer")
	}

	close(wait)

	wire = send(slow, muxSYN|muxACK, nil)
	checkAssetReply(t, wire, []byte("first"), plist.BinaryFormat)

	send(slow, muxACK, nil)
	send(slow, muxFIN|muxACK, nil)

	if len(session.services) != 0 || session.assetReplies != 2 || session.finished {
		t.Fatal("incorrect teardown")
	}

	wire = send(&link.control, muxACK, restoreFrame(t, final))
	if !bytes.Contains(wire, []byte("ReceivedFinalStatusMsg")) || !session.finished {
		t.Fatal("missing final status handshake")
	}
}

func TestRestoreAsyncCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	session := restoreSession{started: true, ctx: ctx, download: mediaClient(), lastCheckpoint: "restore_system_image"}
	defer session.closeServices()

	session.download.Transport = restoreTransport(waitForAssetCancellation)

	_, err := session.handle(asyncAssetRequest(testAssetPort))
	if err != nil {
		t.Fatal(err)
	}

	link := restoreLink{control: restoreMux{connected: true}, nextPort: restoreLocal}

	_, err = link.receive(nil, &session)
	if err != nil {
		t.Fatal(err)
	}

	cancel()

	syn := deviceTCP(muxSYN|muxACK, 0, 1, nil)
	binary.BigEndian.PutUint16(syn[16:], testAssetPort)
	binary.BigEndian.PutUint16(syn[18:], restoreLocal+1)

	_, err = link.receive(syn, &session)
	if !errors.Is(err, context.Canceled) || session.assetReplies != 0 {
		t.Fatal("expected cancellation without a reply", err)
	}

	if !strings.Contains(err.Error(), "restore_system_image") || strings.Contains(err.Error(), testAssetID) {
		t.Fatal("missing checkpoint or unredacted async error", err)
	}
}

func TestRestoreAsyncValidation(t *testing.T) {
	session := restoreSession{
		started:  true,
		ctx:      t.Context(),
		download: mediaClient(),
		media:    &restoreMedia{source: "apple"},
	}

	defer session.closeServices()

	session.download.Transport = restoreTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != ipswURL {
			return nil, errors.New("unexpected URL")
		}

		return &http.Response{
			StatusCode: http.StatusPartialContent,
			Header:     http.Header{"Content-Range": {fmt.Sprintf("bytes %d-%d/%d", osImageOffset, osImageOffset+3, ipswSize)}},
			Body:       io.NopCloser(strings.NewReader("AEA1")),
		}, nil
	})

	message := dict{"MsgType": "AsyncDataRequestMsg", "DataType": "SystemImageData"}

	_, err := session.handle(message)
	if err != nil || len(session.services) != 1 || session.services[0].image.remote != asrPort {
		t.Fatal("default ASR port", err)
	}

	invalidPorts := [...]any{uint64(asrPort), uint64(restorePort), uint64(65536), int64(-1), "12345"}

	for _, port := range invalidPorts {
		message["DataPort"] = port

		_, err = session.handle(message)
		if err == nil {
			t.Fatal("accepted invalid or duplicate port", port)
		}
	}

	message["DataPort"] = uint64(testAssetPort)
	message["DataType"] = "BuildIdentityDict"

	_, err = session.handle(message)
	if err == nil || !strings.Contains(err.Error(), "AsyncDataRequestMsg") {
		t.Fatal("unsupported async request", err)
	}

	message["DataType"] = "RecoveryOSASRImage"

	for offset := 1; offset < maxRestoreServices; offset++ {
		message["DataPort"] = uint64(asrPort + offset)

		_, err = session.handle(message)
		if err != nil {
			t.Fatal("rejected service within limit", offset, err)
		}
	}

	message["DataPort"] = uint64(asrPort + maxRestoreServices)

	_, err = session.handle(message)
	if err == nil {
		t.Fatal("accepted service beyond limit")
	}
}

func TestRestorePendingAssetsOnDisconnect(t *testing.T) {
	session := restoreSession{started: true, ctx: t.Context(), download: mediaClient()}
	session.download.Transport = restoreTransport(waitForAssetCancellation)

	for port := testAssetPort; port < testAssetPort+2; port++ {
		_, err := session.handle(asyncAssetRequest(uint64(port)))
		if err != nil {
			t.Fatal(err)
		}
	}

	// Simulate the engine exiting before either guest SYN-ACK arrives.
	first := session.services[0].fetch
	second := session.services[1].fetch

	err := serveRestore(bytes.NewReader(nil), io.Discard, &session)
	if !errors.Is(err, errRestoreRead) || len(session.services) != 0 {
		t.Fatal("restore services survived disconnect", err)
	}

	if !errors.Is(first.err, context.Canceled) || !errors.Is(second.err, context.Canceled) {
		t.Fatal("pending requests survived disconnect", first.err, second.err)
	}
}

func waitForAssetCancellation(req *http.Request) (*http.Response, error) {
	<-req.Context().Done()

	return nil, req.Context().Err()
}
