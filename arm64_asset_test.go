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
	testAssetURL  = restoreAssetBase + testAssetID
	testAssetCDN  = "https://fcs-keys-pub-prod.cdn-apple.com/fcs-keys/" + testAssetID
)

type restoreAssetCase struct {
	status int
	length int64
	body   string
}

type assetRedirectCase struct {
	name      string
	locations []string
	reason    string
}

func TestRestoreAssetDestinations(t *testing.T) {
	targets := []string{
		testAssetCDN,
		"http://wkms-public.apple.com/fcs-keys/test",
		"https://wkms-public.apple.com.evil.example/fcs-keys/1234567890123456",
		"https://wkms-public.apple.com/fcs-keys/../0123456789012345",
		"https://wkms-public.apple.com/fcs-keys/0000000000000000?extra",
		"file:///tmp/other",
		"https://localhost/",
	}

	session := restoreSession{started: true, ctx: t.Context(), download: mediaClient()}
	defer session.closeServices()

	session.download.Transport = restoreTransport(func(*http.Request) (*http.Response, error) {
		t.Error("attempted network access for invalid asset")

		return nil, errors.New("unexpected request")
	})

	for _, target := range targets {
		message := asyncAssetRequest(testAssetPort)
		message["Arguments"].(dict)["RequestURL"] = target

		_, err := session.handle(message)
		if err == nil || !strings.Contains(err.Error(), "destination") || len(session.services) != 0 {
			t.Fatal("did not reject before network access", err)
		}

		if strings.Contains(err.Error(), target) {
			t.Fatal("asset error disclosed the destination")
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

			if calls == 1 && req.URL.String() == testAssetURL {
				return assetRedirectResponse(http.StatusMovedPermanently, testAssetCDN), nil
			}

			if calls != 2 || req.URL.String() != testAssetCDN {
				t.Fatal("followed an unapproved redirect")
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

		if err == nil || reply != nil || len(session.services) != 0 || calls != 2 || strings.Contains(err.Error(), testAssetID) {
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

	session.services = []*restoreMux{{image: &asrImage{remote: asrPort}}}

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
		session := restoreSession{started: true, ctx: t.Context(), download: mediaClient()}

		session.download.Transport = restoreTransport(func(req *http.Request) (*http.Response, error) {
			if req.Method != http.MethodGet || req.Header.Get("Authorization") != "" || req.Header.Get("Referer") != "" || req.Body != nil {
				t.Error("unexpected asset request")
			}

			target := req.URL.String()
			if target == testAssetURL {
				return assetRedirectResponse(http.StatusMovedPermanently, testAssetCDN), nil
			}

			if target != testAssetCDN {
				return nil, errors.New("unexpected asset destination")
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

		session.services = []*restoreMux{stream}

		link := restoreLink{control: control, nextPort: stream.local}

		send := func(dst []byte, mux *restoreMux, flags byte, payload []byte) []byte {
			t.Helper()

			packets := exchangeRestore(t, &link, &session, mux, flags, payload)

			for _, packet := range packets {
				if packet[29] == muxSYN {
					if binary.BigEndian.Uint16(packet[18:]) != port {
						t.Fatal("wrong guest port")
					}

					continue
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
			if len(session.services) != 2 {
				t.Fatal("missing asset channel")
			}

			channel = session.services[1]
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

		if !bytes.Equal(received, data) || image.acked != image.size {
			t.Fatal("incomplete or corrupt concurrent transfer")
		}

		if len(session.services) != 1 || session.services[0] != stream || session.assetReplies != 1 || session.finished {
			t.Fatal("unexpected service state after asset transfer")
		}

		send(nil, stream, muxACK|muxFIN, nil)

		if len(session.services) != 0 {
			t.Fatal("ASR did not close")
		}
	}
}

func TestAssetRedirectChain(t *testing.T) {
	client := mediaClient()
	chain := [...]string{testAssetURL, testAssetCDN, testAssetCDN + "?first", testAssetCDN + "?second"}
	calls := 0

	client.Transport = restoreTransport(func(req *http.Request) (*http.Response, error) {
		if calls >= len(chain) || req.URL.String() != chain[calls] || req.Method != http.MethodGet {
			t.Fatal("wrong asset destination", calls)
		}

		if req.Header.Get("Referer") != "" || req.Header.Get("Cookie") != "" || req.Header.Get("Accept-Encoding") != "identity" {
			t.Fatal("unexpected redirect headers")
		}

		calls++

		switch calls {
		case 1:
			return assetRedirectResponse(http.StatusFound, testAssetCDN), nil
		case 2:
			return assetRedirectResponse(http.StatusTemporaryRedirect, "?first"), nil
		case 3:
			return assetRedirectResponse(http.StatusPermanentRedirect, "?second"), nil
		}

		return &http.Response{
			StatusCode:    http.StatusOK,
			ContentLength: 4,
			Body:          io.NopCloser(strings.NewReader("data")),
		}, nil
	})

	reply, err := restoreAsset(t.Context(), client, testAssetURL)
	if err != nil || calls != len(chain) || string(reply["ResponseBody"].([]byte)) != "data" {
		t.Fatal("redirect chain", err)
	}

	// The same client serves IPSW ranges and must still stop at redirects.
	calls = 0

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, testAssetURL, nil)
	if err != nil {
		t.Fatal(err)
	}

	req.Header.Set("Accept-Encoding", "identity")

	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}

	resp.Body.Close()

	if calls != 1 || resp.StatusCode != http.StatusFound {
		t.Fatal("asset redirect policy leaked to media client")
	}
}

func TestAssetRedirectRejections(t *testing.T) {
	secrets := [...]string{testAssetID, "secret", "private", "https://"}

	tests := []assetRedirectCase{
		{"downgrade", []string{"http://fcs-keys-pub-prod.cdn-apple.com/fcs-keys/" + testAssetID}, "invalid redirect"},
		{"different service", []string{"https://gs.apple.com/fcs-keys/" + testAssetID}, "unapproved"},
		{"suffix", []string{"https://fcs-keys-pub-prod.cdn-apple.com.invalid/fcs-keys/" + testAssetID}, "unapproved"},
		{"port", []string{"https://wkms-public.apple.com:444/fcs-keys/" + testAssetID}, "unapproved"},
		{"credentials", []string{"https://private:secret@wkms-public.apple.com/fcs-keys/" + testAssetID}, "invalid redirect"},
		{"other asset", []string{"/fcs-keys/different_private_id"}, "changed the asset"},
		{"other path", []string{"/other/" + testAssetID}, "changed the asset"},
		{"fragment", []string{testAssetCDN + "#private"}, "invalid redirect"},
		{"malformed", []string{"https://private.invalid/%zz"}, "failed to contact"},
		{"missing location", []string{""}, "HTTP 301"},
		{"second hop", []string{testAssetCDN, "//private.invalid/" + testAssetID}, "unapproved"},
		{"loop", []string{testAssetCDN, testAssetURL}, "redirect loop"},
		{"limit", []string{testAssetCDN, "?private1", "?private2", "?private3"}, "limit"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := mediaClient()
			calls := 0

			client.Transport = restoreTransport(func(req *http.Request) (*http.Response, error) {
				if calls >= len(test.locations) {
					t.Fatal("contacted rejected destination")
				}

				location := test.locations[calls]
				calls++

				return assetRedirectResponse(http.StatusMovedPermanently, location), nil
			})

			reply, err := restoreAsset(t.Context(), client, testAssetURL)
			if err == nil || reply != nil || calls != len(test.locations) {
				t.Fatal("unexpected redirect result", calls, err)
			}

			message := err.Error()

			for _, secret := range secrets {
				if strings.Contains(message, secret) {
					t.Fatal("disclosed asset data")
				}
			}

			if !strings.Contains(message, test.reason) {
				t.Fatal("unexpected redirect error", message)
			}
		})
	}
}

func assetRequest(port uint64) dict {
	request := dict{
		"MsgType":  "DataRequestMsg",
		"DataType": "URLAsset",
		"Arguments": dict{
			"RequestMethod":            http.MethodGet,
			"RequestURL":               testAssetURL,
			"RequestAdditionalHeaders": dict{"Authorization": "private"},
		},
	}

	if port != 0 {
		request["DataPort"] = port
	}

	return request
}

func asyncAssetRequest(port uint64) dict {
	request := assetRequest(port)
	request["MsgType"] = "AsyncDataRequestMsg"

	return request
}

func assetRequestFrame(t *testing.T, port uint16) []byte {
	t.Helper()

	if port == 0 {
		return restoreFrame(t, assetRequest(0))
	}

	return restoreFrame(t, asyncAssetRequest(uint64(port)))
}

func assetRedirectResponse(status int, location string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header: http.Header{
			"Location":   {location},
			"Set-Cookie": {"private=secret"},
		},
		Body: io.NopCloser(strings.NewReader("redirect")),
	}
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
