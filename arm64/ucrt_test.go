package arm64

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"howett.net/plist"
)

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
