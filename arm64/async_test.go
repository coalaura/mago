package arm64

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

const (
	secondAssetURL = restoreAssetBase + "other_asset_123456"

	// Port pair and reply size from the 26C91 restore trace.
	traceAssetPort = restoreLocal + 2
	traceAssetSize = 453
	traceAssetEnd  = 1 + traceAssetSize // SYN consumes one sequence number.
)

type restoreResetCase struct {
	name     string
	flags    byte
	seq, ack uint32
}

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

	if len(session.services) != 3 {
		t.Fatal("counted unacknowledged asset as complete")
	}

	send(fast, muxRST, []byte("Connection closed"))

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

	send(stream, muxRST|muxACK, nil)

	wire = send(&link.control, muxACK, notice)
	if len(wire) != 0 || session.asyncWaits != 2 || len(session.services) != 1 || session.services[0] != slow || session.finished {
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

	send(slow, muxFIN|muxACK, nil)

	if len(session.services) != 0 || session.assetAcked != 2 || session.assetSent != 2 || session.assetQueued != 2 || session.finished {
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
	if !errors.Is(err, context.Canceled) || session.assetQueued != 0 {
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

func TestRestoreAssetTeardown(t *testing.T) {
	body := bytes.Repeat([]byte{7}, 241)
	closeFlags := [...]byte{muxRST, muxRST | muxACK, muxACK}

	for _, flags := range closeFlags {
		t.Run(fmt.Sprintf("flags_%02x", flags), func(t *testing.T) {
			session := testAssetSession(t, body, http.Header{"Content-Type": {"application/test-asset"}})
			image := &asrImage{
				remote: 12346,
				size:   2 * muxWindow,
				stream: bytes.NewReader(make([]byte, 2*muxWindow)),
			}

			stream := &restoreMux{image: image, local: traceAssetPort - 1, connected: true}
			link := restoreLink{control: restoreMux{connected: true, tx: 65534}, nextPort: stream.local}

			session.addService(stream)
			exchangeRestore(t, &link, session, stream, muxACK, nil)

			open := exchangeRestore(t, &link, session, &link.control, muxACK, assetRequestFrame(t, traceAssetPort))
			if len(session.services) != 2 || len(open) != 2 || open[0][29] != muxACK || open[1][29] != muxSYN {
				t.Fatal("expected data port")
			}

			local := binary.BigEndian.Uint16(open[1][16:])
			remote := binary.BigEndian.Uint16(open[1][18:])

			if local != traceAssetPort+1 || remote != traceAssetPort {
				t.Fatal("colliding source port or changed destination")
			}

			asset := session.services[1]

			reply := exchangeRestore(t, &link, session, asset, muxSYN|muxACK, nil)
			if len(reply) != 2 || len(reply[1]) != muxHeader+traceAssetSize {
				t.Fatal("unexpected reply framing")
			}

			if session.assetQueued != 1 || session.assetSent != 1 || session.assetAcked != 0 {
				t.Fatal("unexpected reply", session.assetStats(), asset.sent)
			}

			checkAssetReply(t, reply[1][muxHeader:], body, plist.BinaryFormat)

			closePackets := exchangeRestore(t, &link, session, asset, flags, nil)

			if flags == muxACK {
				if len(closePackets) != 1 || closePackets[0][29] != muxRST {
					t.Fatal("missing host USBMux disconnect")
				}
			} else if len(closePackets) != 0 {
				t.Fatal("sent a reply to RST")
			}

			// A crossing RST must not acknowledge the asset a second time.
			exchangeRestore(t, &link, session, asset, muxRST, []byte("Connection closed"))

			if !asset.closed || session.assetAcked != 1 {
				t.Fatal("expected one acknowledged asset", session.assetStats())
			}

			if len(session.services) != 1 || session.services[0] != stream || session.finished {
				t.Fatal("asset teardown disturbed ASR")
			}

			exchangeRestore(t, &link, session, stream, muxACK, nil)

			if image.acked != muxWindow || image.offset != image.size {
				t.Fatal("ASR did not advance after URLAsset")
			}

			exchangeRestore(t, &link, session, stream, muxRST, nil)

			if image.acked != image.size || len(session.services) != 0 || session.finished {
				t.Fatal("ASR teardown must still wait for restore status")
			}
		})
	}
}

func TestRestoreRejectsPrematureReset(t *testing.T) {
	// The trace did not record the reset's ACK field.
	tests := []restoreResetCase{
		{"no progress", muxRST, 1, 1},
		{"partial", muxRST | muxACK, 1, traceAssetEnd - 1},
		{"out of window", muxRST, 1, traceAssetEnd + 1},
		{"stale", muxRST, 1, 0},
		{"out of order", muxRST, 2, traceAssetEnd},
		{"invalid flags", muxRST | muxSYN, 1, traceAssetEnd},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var link restoreLink

			asset := &restoreMux{
				connected:    true,
				local:        restoreLocal + 1,
				replyPort:    testAssetPort,
				sent:         traceAssetEnd,
				received:     1,
				acknowledged: 1,
				assetEnds:    []uint32{traceAssetEnd},
			}

			session := restoreSession{started: true, assetRequests: 1, assetQueued: 1, assetSent: 1}
			session.addService(asset)

			reason := []byte("Connection closed\n" + testAssetURL)
			frame := deviceTCP(test.flags, test.seq, test.ack, reason)
			binary.BigEndian.PutUint16(frame[16:], testAssetPort)
			binary.BigEndian.PutUint16(frame[18:], asset.local)

			_, err := link.receive(frame, &session)
			if err == nil || asset.closed || session.assetAcked != 0 || len(session.services) != 1 {
				t.Fatal("accepted incomplete delivery")
			}

			message := err.Error()
			if strings.Contains(message, testAssetID) {
				t.Fatal("reset diagnostics disclosed the asset ID")
			}

			if !strings.Contains(message, "closed") || !strings.Contains(message, "previous=1 sent=454") {
				t.Fatal("invalid reset diagnostics", err)
			}

			if test.ack == traceAssetEnd-1 && !strings.Contains(message, "in-flight=1 ") {
				t.Fatal("stale byte count", err)
			}
		})
	}

	asset := restoreMux{connected: true, local: restoreLocal + 1, replyPort: testAssetPort, sent: traceAssetEnd, received: 1}
	frame := deviceTCP(muxRST, 1, traceAssetEnd, []byte("Connection refused"))
	binary.BigEndian.PutUint16(frame[16:], asset.replyPort)
	binary.BigEndian.PutUint16(frame[18:], asset.local)

	_, err := asset.accept(frame, &restoreSession{})
	if err == nil || asset.closed {
		t.Fatal("accepted explicit refusal")
	}

	control := restoreMux{connected: true, sent: traceAssetEnd}

	_, err = control.accept(deviceTCP(muxRST, 0, traceAssetEnd, nil), &restoreSession{})
	if err == nil {
		t.Fatal("accepted control reset")
	}
}

func TestRestoreAssetPartialWindow(t *testing.T) {
	session := testAssetSession(t, make([]byte, 512), nil)
	link := restoreLink{control: restoreMux{connected: true}, nextPort: restoreLocal}
	exchangeRestore(t, &link, session, &link.control, muxACK, restoreFrame(t, assetRequest(testAssetPort)))
	asset := session.services[0]

	frame := deviceTCP(muxSYN|muxACK, 0, 1, nil)
	binary.BigEndian.PutUint16(frame[16:], asset.replyPort)
	binary.BigEndian.PutUint16(frame[18:], asset.local)
	binary.BigEndian.PutUint16(frame[30:], 1) // 256 bytes

	_, err := link.receive(frame, session)
	if err != nil {
		t.Fatal(err)
	}

	if session.assetQueued != 1 || session.assetSent != 0 || asset.sent != 257 || len(asset.outgoing) == 0 {
		t.Fatal("counted partially transmitted asset")
	}

	frame[29] = muxRST
	binary.BigEndian.PutUint32(frame[20:], asset.received)
	binary.BigEndian.PutUint32(frame[24:], asset.sent)

	_, err = link.receive(frame, session)
	if err == nil || session.assetAcked != 0 || asset.closed {
		t.Fatal("closed with unsent data")
	}
}

func TestRestoreInlineAssetAccounting(t *testing.T) {
	session := testAssetSession(t, []byte("ok"), nil)
	start := ^uint32(0) - 7
	control := restoreMux{connected: true, sent: start, acknowledged: start}
	requests := bytes.Repeat(assetRequestFrame(t, 0), 2)

	_, err := control.accept(deviceTCP(muxACK, 0, start, requests), session)
	if err != nil || len(control.assetEnds) != 2 || session.assetQueued != 2 || session.assetSent != 2 || session.assetAcked != 0 {
		t.Fatal("incorrect inline counters after wrap", session.assetStats(), err)
	}

	first := control.assetEnds[0]
	acks := [...]uint32{first, first, control.sent - 1}

	for _, ack := range acks {
		_, err = control.accept(deviceTCP(muxACK, control.received, ack, nil), session)
		if err != nil || session.assetAcked != 1 {
			t.Fatal("incorrect partial acknowledgement", session.assetStats(), err)
		}
	}

	final := dict{"MsgType": "StatusMsg", "Status": uint64(0)}

	_, err = session.handle(final)
	if err == nil || session.finished {
		t.Fatal("accepted final status before last byte")
	}

	_, err = control.accept(deviceTCP(muxACK, control.received, control.sent, restoreFrame(t, final)), session)
	if err != nil || !session.finished || session.assetAcked != 2 {
		t.Fatal("missing cumulative acknowledgement on final status", session.assetStats(), err)
	}
}

func testAssetSession(t *testing.T, body []byte, header http.Header) *restoreSession {
	t.Helper()

	session := &restoreSession{started: true, ctx: t.Context(), download: mediaClient()}
	t.Cleanup(session.closeServices)

	session.download.Transport = restoreTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        header,
			ContentLength: int64(len(body)),
			Body:          io.NopCloser(bytes.NewReader(body)),
		}, nil
	})

	return session
}

func waitForAssetCancellation(req *http.Request) (*http.Response, error) {
	<-req.Context().Done()

	return nil, req.Context().Err()
}
