package arm64

import (
	"bytes"
	"encoding/asn1"
	"fmt"
	"strings"
	"testing"
	"time"

	"howett.net/plist"
)

type testUCRTEnvelope struct {
	Version int
	Fields  [][]byte
}

func TestUCRTStatus(t *testing.T) {
	log := "---------REQUEST START---------\nURL: https://tbsc.apple.com/ucrt/vend2\n----------REQUEST END----------\n---------RESPONSE START---------\nHTTP Status Code: 400 (bad request)\nContent-Length: 0\n----------RESPONSE END----------\nFailed to issue UCRT: private Server error: 400 (bad request)\nRetrieving production UCRT failed\nSkipping local policy generation.\n"

	var out bytes.Buffer

	trace := provisioningTrace{warnings: &out}

	for _, b := range []byte(log) {
		trace.Write([]byte{b})
	}

	err := policyTimeline(strings.NewReader(log), "", 0x123456789abcdef, nil, &out)
	if err != nil {
		t.Fatal(err)
	}

	keys := []string{"http_status=400 declared_body_bytes=0", "UCRT_http_400", "rejected (HTTP 400)"}

	for _, key := range keys {
		if !strings.Contains(out.String(), key) {
			t.Fatal(out.String())
		}
	}

	if strings.Contains(out.String(), "private") {
		t.Fatal(out.String())
	}
}

func TestUCRTFields(t *testing.T) {
	xml := func(m map[string]any) []byte {
		b, err := plist.Marshal(m, plist.XMLFormat)
		if err != nil {
			t.Fatal(err)
		}

		return b
	}

	info := xml(map[string]any{
		"DeviceID":         map[string]string{"UniqueDeviceID": "0000FE00-0123456789ABCDEF", "SerialNumber": "VM6789ABCDEF"},
		"DeviceInfo":       map[string]any{"UniqueChipID": uint64(0x123456789abcdef), "ProductType": "VirtualMac2,1", "BuildVersion": IPSWBuild},
		"UIKCertification": map[string]any{"ChipID": uint64(0xfe00), "BoardId": uint64(32), "Ap,RemotePolicyNonceHash": make([]byte, 48)},
	})

	b := bytes.TrimSpace(xml(map[string]any{"ActivationInfoXML": info}))
	log := fmt.Sprintf("URL: https://tbsc.apple.com/ucrt/vend2\nContent-Length: %d\n%s\n----------REQUEST END----------\nSkipping local policy generation.\n", len(b)+1, b)

	var out bytes.Buffer

	err := policyTimeline(strings.NewReader(log), "", 0x123456789abcdef, nil, &out)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(out.String(), "declared_length_match=true device_id_consistent=true model_build_match=true remote_nonce_hash_bytes=48") || !strings.Contains(out.String(), "serial_consistent=true machine_ecid_match=true") || strings.Contains(out.String(), "0123456789ABCDEF") {
		t.Fatal(out.String())
	}

	out.Reset()

	var u ucrtExchange

	u.observe([]byte("URL: https://tbsc.apple.com/ucrt/vend2"), 0, &out)
	u.observe([]byte("<?xml "+strings.Repeat("x", 65536)), 0, &out)

	if len(u.body) != 0 || !strings.Contains(out.String(), "size limit") {
		t.Fatal(out.String())
	}
}

func TestRestoreClockSamples(t *testing.T) {
	var out bytes.Buffer

	now := time.Date(2026, 12, 29, 17, 36, 55, 0, time.UTC)

	nowFunc := func() time.Time {
		return now
	}

	clock := ucrtClock{now: nowFunc}

	clock.observe([]byte("VMApple | clock guest_ms=2359952 host_ms=2665299 guest_minus_host_ms=-305347"), &out)
	clock.observe([]byte("com.apple.xpc.launchd|2026-12-29 17:31:47.250000 (system)"), &out)
	now = now.Add(time.Second)
	clock.observe([]byte("URL: https://tbsc.apple.com/ucrt/vend2"), &out)
	clock.observe([]byte("---------RESPONSE START---------"), &out)
	now = now.Add(2500 * time.Millisecond)
	clock.observe([]byte("Date: Tue, 29 Dec 2026 17:36:58 GMT"), &out)
	clock.observe([]byte("----------RESPONSE END----------"), &out)

	fields := []string{"host_minus_guest_sample_ms=307750 sample_age_ms=1000", "latest_timer_guest_minus_host_ms=-305347", "server_minus_host_ms=-500 exchange_ms=2500"}

	for _, field := range fields {
		if !strings.Contains(out.String(), field) {
			t.Fatal(out.String())
		}
	}

	if clock.now == nil || clock.timerSeen || !clock.observed.IsZero() {
		t.Fatal("stale clock state")
	}
}

func TestUCRTLiveExchange(t *testing.T) {
	marshal := func(data any) []byte {
		result, err := plist.Marshal(data, plist.XMLFormat)
		if err != nil {
			t.Fatal(err)
		}

		return result
	}

	id := "0000FE00-0123456789ABCDEF"
	info := marshal(map[string]any{"DeviceID": map[string]string{"UniqueDeviceID": id, "SerialNumber": "VM6789ABCDEF"}})
	body := bytes.TrimSpace(marshal(map[string]any{"ActivationInfoXML": info}))
	headers := []string{id, "private"}

	for _, header := range headers {
		raw := fmt.Sprintf("---------REQUEST START---------\nURL: https://tbsc.apple.com/ucrt/vend2\nMETHOD: POST\nContent-Type: application/xml\nx-jmet-deviceid: %s\nContent-Length: %d\n%s\n----------REQUEST END----------\n---------RESPONSE START---------\nHTTP Status Code: 400 (bad request)\nX-Apple-Error-Id: private\nContent-Length: 0\n----------RESPONSE END----------\nRemote Policy Reset: Success!\nRetrieving production UCRT failed\nFailed to issue DCRT: Unsupported certificate type: 1.\nRetrieving production DCRT failed, but proceeding anyways\nSkipping local policy generation.\nwriting system recoveryOS local policy\n", header, len(body)+1, body)
		raw = strings.ReplaceAll(raw, "\n", "\r\n")

		var out bytes.Buffer

		trace := provisioningTrace{warnings: &out, machine: 0x123456789abcdef}

		for _, b := range []byte(raw) {
			trace.Write([]byte{b})
		}

		trace.summary(&out)

		keys := []string{"declared_length_match=true", "machine_ecid_match=true", fmt.Sprintf("header_id_match=%t", header == id), "apple_error_id_present=true", "UCRT_last_http=400", "remote_nonce_reset_seen=true", "DCRT_unsupported_type_1=true", "normal_skip_seen=true normal_write_seen=false", "recovery_write_seen=true"}

		for _, key := range keys {
			if !strings.Contains(out.String(), key) {
				t.Errorf("missing %s in %s", key, out.String())
			}
		}

		if strings.Contains(out.String(), id) || strings.Contains(out.String(), "private") || strings.Contains(out.String(), "VM6789ABCDEF") || len(trace.exchange.body) > 0 {
			t.Fatal("identity data leaked or retained")
		}
	}
}

func TestUCRTEnvelopeShape(t *testing.T) {
	fields := [][]byte{make([]byte, 32), make([]byte, 65), make([]byte, 16), make([]byte, 16), {1}}

	encode := func() []byte {
		data, err := asn1.Marshal(testUCRTEnvelope{2, fields})
		if err != nil {
			t.Fatal(err)
		}

		return data
	}

	blob := encode()
	if !certificationV2(blob) || certificationV2(append(blob, 0)) || certificationV2(blob[:len(blob)-1]) {
		t.Fatal("envelope boundaries")
	}

	fields[2] = nil

	if certificationV2(encode()) {
		t.Fatal("missing field accepted")
	}
}
