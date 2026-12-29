package arm64

import (
	"bytes"
	"io"
	"strings"
	"testing"
)

func TestProvisionSerialBoundaries(t *testing.T) {
	exchange := "---------REQUEST START---------\n" + ucrtURL + "\n----------REQUEST END----------\n---------RESPONSE START---------\nHTTP Status Code: 400\nx-apple-error-id: PRIVATE\ncontent-length: 0\n----------RESPONSE END----------\n"
	unrelated := "---------REQUEST START---------\nURL: https://example.org\n----------REQUEST END----------\n---------RESPONSE START---------\nHTTP Status Code: 200\n----------RESPONSE END----------\n"

	endings := []string{"\n", "\r\n", "\r\r\n"}

	for _, eol := range endings {
		data := []byte(strings.ReplaceAll(exchange+unrelated, "\n", eol))

		var (
			live   bytes.Buffer
			replay bytes.Buffer
		)

		trace := provisioningTrace{warnings: &live}

		for i := range data {
			trace.Write(data[i : i+1])
		}

		trace.summary(&live)

		err := policyTimeline(bytes.NewReader(data), "", 0, nil, &replay)
		if err != nil {
			t.Fatal(err)
		}

		reports := []string{live.String(), replay.String()}
		markers := []string{"http_status=400 declared_body_bytes=0 apple_error_id_present=true", "requests_seen=1 responses_seen=1 last_http_source=response", "UCRT_last_http=400"}

		for _, report := range reports {
			for _, marker := range markers {
				if !strings.Contains(report, marker) || strings.Contains(report, "PRIVATE") {
					t.Fatalf("bad report for %q: %s", eol, report)
				}
			}
		}
	}

	trace := provisioningTrace{warnings: io.Discard}
	io.WriteString(&trace, "Failed to issue UCRT: PRIVATE Server error: 400 (bad request)\n")

	if trace.ucrtHTTP != 400 || !trace.statusFromGuest || trace.responses != 0 {
		t.Fatal("lost guest-only error")
	}

	io.WriteString(&trace, strings.Replace(exchange, "400", "200", 1))

	if trace.ucrtHTTP != 200 || trace.statusFromGuest || trace.rejectedUCRT {
		t.Fatal("stale error after retry")
	}
}

func TestCertificateCheckpointRelay(t *testing.T) {
	var r certificateRelay

	prefix := "VMApple | certificate relay phase=create_production_"
	r.observe([]byte(prefix + "ucrt new_dials=0"))

	if r.ucrt.status() != "unknown" {
		t.Fatal("partial line classified")
	}

	r.observe([]byte(prefix + "dcrt new_dials=0 connected=0 refused=0 dial_errors=0 protocol_errors=0 guest_to_host=0 host_to_guest=0 (all channels during checkpoint)"))
	r.observe([]byte(prefix + "ucrt new_dials=1 connected=1 refused=0 dial_errors=0 protocol_errors=0 guest_to_host=54 host_to_guest=3"))

	if r.dcrt.status() != "idle" || r.ucrt.status() != "traffic" {
		t.Fatalf("mixed checkpoints %+v", r)
	}

	r.observe([]byte(prefix + "ucrt new_dials=1 connected=0 refused=1 dial_errors=0 protocol_errors=0 guest_to_host=0 host_to_guest=0"))

	if r.ucrt.status() != "relay_error_seen" {
		t.Fatal("lost refusal")
	}
}

func TestProvisioningGate(t *testing.T) {
	other := "3D3287DE-280D-4619-AAAB-D97469CA9C71"
	h := strings.Repeat("A", 96)
	dirs := iscDirectory{
		2: {iscTestGroup: 3, other: 6}, 3: {"LOCALPOLICY": 4}, 4: {h + ".RECOVERY.IMG4": 5},
		6: {"LOCALPOLICY": 7}, 7: {h + ".RECOVERY.IMG4": 8},
	}

	files := newPrebootFiles()
	files.inodes[8] = prebootFile{size: 1024}
	files.inodes[5] = prebootFile{size: 1024}
	recoveryGroups := map[string]bool{}

	inspect := func() provisionState {
		s := provisionState{
			system:    1,
			data:      1,
			active:    1,
			payloads:  []bootExtents{{"main", "Preboot", 1, 2}, {"recovery", "Recovery", 3, 4}},
			bank:      bankInfo{volume: strings.Repeat(iscTestGroup+":", 2) + iscTestGroup},
			slotReady: true,
		}

		files.policies(dirs, iscTestGroup, recoveryGroups, &s.bootGroup)

		err := dirs.report(iscTestGroup, io.Discard, &s.bootGroup)
		if err != nil {
			t.Fatal(err)
		}

		return s
	}

	if inspect().ready(false) == nil {
		t.Fatal("unrelated recovery policy accepted")
	}

	recoveryGroups[other] = true

	s := inspect()

	err := s.ready(false)
	if err != nil {
		t.Fatal(err)
	}

	if s.ready(true) == nil {
		t.Fatal("recovery alone cannot authorize normal startup")
	}

	dirs[4][h+".IMG4"] = 9

	if inspect().ready(true) == nil || inspect().ready(false) == nil {
		t.Fatal("zero length or missing inode must require review")
	}

	files.inodes[9] = prebootFile{size: 2048}

	s = inspect()
	err = s.ready(true)

	if err != nil || !s.pairFiles || s.ready(false) == nil {
		t.Fatalf("bad transition %v %+v", err, s)
	}

	s.slotReady = false
	if s.ready(true) == nil {
		t.Fatal("identity mismatch accepted")
	}

	s.slotReady = true
	s.active = 0

	if s.ready(true) == nil {
		t.Fatal("missing active selector accepted")
	}
}

func TestProvisionProcessReset(t *testing.T) {
	var b bootEvidence

	names := []string{"mobileactivationd", "bootpolicyd", "InstallAssistant"}

	for _, name := range names {
		b.observe([]byte("VMApple | boot process hint=" + name + " instructions=123"))
	}

	if !b.activation || !b.policyTool || !b.installer {
		t.Fatal("lost process hints")
	}

	b.observe([]byte("VMApple | boot attempt=2"))

	if b.activation || b.policyTool || b.installer {
		t.Fatal("stale process hints")
	}
}

func TestProvisionRuntimeReport(t *testing.T) {
	stats := "VMApple | IPv4 DHCP_offer/ack=1/1 DNS_answer/empty/nxdomain/error=4/0/0/0 NTP_tx/rx=8/8 TCP_syn/synack/rst_rx=3/2/0 TCP443_tx/rx=7/9\n"
	raw := "VMApple | boot attempt=1 trial=false\n" + stats + "VMApple | boot process hint=Activate Mac instructions=2\nPRIVATE\n"

	var wide bytes.Buffer

	wide.Write([]byte{0xff, 0xfe})

	for _, ch := range []byte(raw) {
		wide.WriteByte(ch)
		wide.WriteByte(0)
	}

	var report bytes.Buffer

	err := policyTimeline(&wide, "", 0, nil, &report)
	if err != nil {
		t.Fatal(err)
	}

	s := report.String()
	if strings.Contains(s, "PRIVATE") || !strings.Contains(s, "activation=true") || !strings.Contains(s, "dhcp_ack=true dns_answer=true ntp_rx=true tcp443_tx=true tcp443_rx=true") {
		t.Fatal(s)
	}

	var b bootEvidence

	io.WriteString(&b, raw+"VMApple | boot attempt=2 trial=false\n")

	if b.network.seen || b.activation {
		t.Fatal("stale network or activation hints")
	}
}
