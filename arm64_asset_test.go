package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"howett.net/plist"
)

const (
	testAssetID   = "public-test-asset_01=="
	testAssetPort = 23456
)

type restoreAssetCase struct {
	status int
	length int64
	body   string
}

func TestRestoreAssetDestinations(t *testing.T) {
	client := mediaClient()
	targets := []string{
		"http://wkms-public.apple.com/fcs-keys/test",
		"https://wkms-public.apple.com.evil.example/fcs-keys/1234567890123456",
		"https://wkms-public.apple.com/fcs-keys/../0123456789012345",
		"https://wkms-public.apple.com/fcs-keys/0000000000000000?extra",
		"file:///tmp/other",
		"https://localhost/",
	}

	for _, target := range targets {
		_, err := restoreAsset(t.Context(), client, dict{"RequestMethod": http.MethodGet, "RequestURL": target})
		if err == nil || !strings.Contains(err.Error(), "destination") {
			t.Fatal("did not reject before network access", err)
		}
	}
}

func TestRestoreAssetPolicy(t *testing.T) {
	tests := []restoreAssetCase{
		{http.StatusFound, 0, ""},
		{http.StatusNotFound, 3, "bad"},
		{http.StatusOK, 0, ""},
		{http.StatusOK, 5, "bad"},
		{http.StatusOK, restoreAssetLimit + 1, "bad"},
		{http.StatusOK, -1, strings.Repeat("X", restoreAssetLimit+1)},
	}

	for _, test := range tests {
		client := mediaClient()
		calls := 0

		client.Transport = restoreTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			if calls != 1 || req.URL.String() != restoreAssetBase+testAssetID {
				t.Fatal("followed a redirect")
			}

			return &http.Response{
				StatusCode:    test.status,
				ContentLength: test.length,
				Header:        http.Header{"Location": {"https://example.invalid/"}},
				Body:          io.NopCloser(strings.NewReader(test.body)),
			}, nil
		})

		session := restoreSession{started: true, ctx: t.Context(), download: client}
		reply, err := session.handle(assetRequest(testAssetPort))

		if err == nil || reply != nil || session.asset != nil || calls != 1 || strings.Contains(err.Error(), testAssetID) {
			t.Fatal("bad response accepted or logged", test.status, test.length, err)
		}
	}

	client := mediaClient()

	client.Transport = restoreTransport(func(req *http.Request) (*http.Response, error) {
		return nil, errors.New("private transport error")
	})

	session := restoreSession{started: true, ctx: t.Context(), download: client}

	_, err := session.handle(assetRequest(0))
	if err == nil || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), testAssetID) {
		t.Fatal("unredacted asset failure")
	}

	session.asr = &asrImage{remote: asrPort}
	invalidPorts := [...]uint64{restorePort, asrPort, 65536}

	for _, port := range invalidPorts {
		_, err := session.handle(assetRequest(port))
		if err == nil || session.assetRequests != 1 {
			t.Fatal("accepted invalid asset port", port)
		}
	}
}

func TestAssetDuringASR(t *testing.T) {
	ports := [...]uint16{0, testAssetPort}
	data := bytes.Repeat([]byte{1, 2, 3, 4}, asrChunk)
	body := bytes.Repeat([]byte{0xac}, muxWindow+77)

	for _, port := range ports {
		image := &asrImage{remote: asrPort, size: uint64(len(data)), stream: bytes.NewReader(data), initialized: true}
		session := restoreSession{started: true, ctx: t.Context(), asr: image, download: mediaClient()}

		session.download.Transport = restoreTransport(func(req *http.Request) (*http.Response, error) {
			if req.Method != http.MethodGet || req.URL.String() != restoreAssetBase+testAssetID || req.Header.Get("Authorization") != "" || req.Body != nil {
				t.Fatal("unexpected asset request")
			}

			return &http.Response{
				StatusCode:    http.StatusOK,
				ContentLength: int64(len(body)),
				Body:          io.NopCloser(bytes.NewReader(body)),
				Header:        http.Header{"Set-Cookie": {"private"}},
			}, nil
		})

		// Exercise both USB and TCP sequence wraparound during the transfer.
		control := restoreMux{connected: true, tx: 65533}
		stream := &restoreMux{
			connected:    true,
			local:        restoreLocal + 1,
			image:        image,
			sent:         ^uint32(0) - 7,
			acknowledged: ^uint32(0) - 7,
		}

		link := restoreLink{control: control, asr: stream, nextPort: stream.local}
		sequence := control.tx

		send := func(dst []byte, mux *restoreMux, flags byte, payload []byte) []byte {
			t.Helper()

			local, remote := mux.ports()
			frame := deviceTCP(flags, mux.received, mux.sent, payload)
			binary.BigEndian.PutUint16(frame[16:], remote)
			binary.BigEndian.PutUint16(frame[18:], local)

			packets, err := link.receive(frame, &session)
			if err != nil || len(packets) > muxBatchSize {
				t.Fatal("USBMux", err)
			}

			for _, packet := range packets {
				if binary.BigEndian.Uint16(packet[12:]) != sequence {
					t.Fatal("USB sequence gap")
				}

				sequence++

				if packet[29] == muxSYN {
					if binary.BigEndian.Uint16(packet[18:]) != port {
						t.Fatal("wrong guest port")
					}

					continue
				}

				if binary.BigEndian.Uint16(packet[16:]) != local || binary.BigEndian.Uint16(packet[18:]) != remote {
					t.Fatal("mixed channels")
				}

				dst = append(dst, packet[muxHeader:]...)
			}

			return dst
		}

		received := send(make([]byte, 0, len(data)), stream, muxACK, nil)
		frame := assetRequestFrame(t, port)

		send(nil, &link.control, muxACK, frame[:2])
		wire := send(nil, &link.control, muxACK, frame[2:])
		channel := &link.control
		format := plist.XMLFormat

		if port != 0 {
			channel = session.asset
			if len(wire) != 0 || channel == nil || channel.local == stream.local {
				t.Fatal("invalid asset channel")
			}

			wire = send(wire, channel, muxSYN|muxACK, nil)
			format = plist.BinaryFormat
		}

		received = send(received, stream, muxACK, nil)

		if image.acked != muxWindow || len(wire) == 0 {
			t.Fatal("lost ASR or asset progress")
		}

		for attempt := 0; attempt < 8 && len(channel.outgoing) != 0; attempt++ {
			wire = send(wire, channel, muxACK, nil)
		}

		checkAssetReply(t, wire, body, format)
		send(nil, channel, muxACK, nil)

		if port != 0 {
			if !channel.closing {
				t.Fatal("no asset FIN")
			}

			send(nil, channel, muxACK|muxFIN, nil)
		}

		for attempt := 0; attempt < 8 && !stream.closing; attempt++ {
			received = send(received, stream, muxACK, nil)
		}

		if !bytes.Equal(received, data) || image.acked != image.size || session.asset != nil || session.assetReplies != 1 || session.finished {
			t.Fatal("incomplete or corrupt concurrent transfer")
		}

		send(nil, stream, muxACK|muxFIN, nil)

		if link.asr != nil || session.asr != nil {
			t.Fatal("ASR did not close")
		}
	}
}

func assetRequest(port uint64) dict {
	request := dict{
		"MsgType":  "DataRequestMsg",
		"DataType": "URLAsset",
		"Arguments": dict{
			"RequestMethod":            http.MethodGet,
			"RequestURL":               restoreAssetBase + testAssetID,
			"RequestAdditionalHeaders": dict{"Authorization": "private"},
		},
	}

	if port != 0 {
		request["DataPort"] = port
	}

	return request
}

func assetRequestFrame(t *testing.T, port uint16) []byte {
	t.Helper()

	request := assetRequest(uint64(port))

	if port != 0 {
		request["MsgType"] = "AsyncDataRequestMsg"
	}

	encoded, err := plist.Marshal(request, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}

	frame := make([]byte, 4, 4+len(encoded))
	binary.BigEndian.PutUint32(frame, uint32(len(encoded)))

	return append(frame, encoded...)
}

func checkAssetReply(t *testing.T, wire, body []byte, format int) {
	t.Helper()

	if len(wire) < 4 || int(binary.BigEndian.Uint32(wire)) != len(wire)-4 {
		t.Fatal("bad asset framing")
	}

	var response dict

	got, err := plist.Unmarshal(wire[4:], &response)
	if err != nil || got != format {
		t.Fatal("invalid URLAsset plist", got, err)
	}

	if response["ResponseStatus"] != uint64(http.StatusOK) || response["ResponseBodyDone"] != true {
		t.Fatal("invalid URLAsset status")
	}

	if !bytes.Equal(response["ResponseBody"].([]byte), body) || response["ResponseHeaders"].(dict)["Set-Cookie"] != nil {
		t.Fatal("invalid URLAsset body or headers")
	}
}
