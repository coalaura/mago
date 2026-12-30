package arm64

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type splitEvidenceStep struct {
	input string
	want  string
}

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

	session := sessionInventory{before: s, after: s, checked: true}
	session.before.normalFile = false

	err = session.verifyReady()
	if err != nil {
		t.Fatal(err)
	}

	session.after.bank.volume = "different"

	if session.verifyReady() == nil {
		t.Fatal("changed volume accepted")
	}

	session.after = s
	session.after.normalFile = false

	if session.verifyReady() == nil {
		t.Fatal("missing policy accepted")
	}

	session.after = s
	session.checked = false

	if session.verifyReady() == nil {
		t.Fatal("unchecked after-state accepted")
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

func TestProvisionTransportEvidence(t *testing.T) {
	var b bootEvidence

	prefix := "VMApple | "

	lines := []string{
		"boot attempt=1 trial=false",
		"EL0 entry space=1 PC=0x100 startup_hint=WindowServer instructions=1",
		"WindowServer spaces=13 exit_requests=12 abort_requests=1",
		"TCPv4 SYN_coalesced=0 SYNACK_matched=23 SYNACK_unmatched=0 handshake_ACK=0 data_valid_rx=23",
		"TCPv4 SYN_coalesced=0 SYNACK_matched=1 SYNACK_unmatched=0 handshake_ACK=4",
		"VirtIO RX SYNACK_dma=256 head_reused=239 invalid=0 mac_mismatch=0",
		"TCPv4 ACK_tx/rx=0/0 payload_bytes_tx/rx=0/0",
		"TCP path mode=Compat guest_csum=true unscaled_syn=2 SYNACK_hints=6 readback_bad=0 zero_window=0 invalid_tx=0 tcp443_payload_tx/rx=0/0",
	}

	for _, line := range lines {
		b.observe([]byte(prefix + line))
	}

	var report bytes.Buffer

	b.report(nil, &report)

	expected := []string{"stage=reply_without_observed_ack matched=23 dma=256 handshake_ACK=0", "port443_bytes_tx/rx=0/0", "WindowServer_spaces=13 exit_requests=12 abort_requests=1"}

	for _, want := range expected {
		if !strings.Contains(report.String(), want) {
			t.Fatal(report.String())
		}
	}

	b.observe([]byte(prefix + "TCPv4 SYN_coalesced=0 SYNACK_matched=24 SYNACK_unmatched=0 handshake_ACK=1 data_valid_rx=24"))
	report.Reset()

	if b.report(nil, &report) || !strings.Contains(report.String(), "stage=handshake_observed") {
		t.Fatal(report.String())
	}

	b.observe([]byte(prefix + "boot attempt=2 trial=false"))

	if b.windowSpaces != 0 || b.windowSummary || b.network != (bootNetwork{}) {
		t.Fatal("previous attempt leaked")
	}
}

func TestProvisionLogsAreIndependent(t *testing.T) {
	dir := t.TempDir()

	opts := Options{RestoreLog: filepath.Join(dir, "install"), RuntimeLog: filepath.Join(dir, "boot")}

	err := os.WriteFile(opts.RestoreLog, []byte("Failed to issue UCRT: Server error: 400 (bad request)\nSkipping local policy generation.\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}

	err = os.WriteFile(opts.RuntimeLog, []byte("VMApple | boot attempt=2 trial=false\nVMApple | boot process hint=ActivationUI instructions=1\n"), 0600)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	err = opts.provisionReports("", provisionState{}, &out)
	if err != nil {
		t.Fatal(err)
	}

	install, boot, ok := strings.Cut(out.String(), "evidence input=runtime-log")
	if !ok || !strings.Contains(install, "UCRT_last_http=400") || strings.Contains(boot, "UCRT_last_http=400") || !strings.Contains(boot, "activation=true") || !strings.Contains(boot, "No UCRT exchange") || strings.Contains(out.String(), dir) {
		t.Fatal(out.String())
	}
}

func TestUCRTRetryIsolation(t *testing.T) {
	var out bytes.Buffer

	trace := provisioningTrace{warnings: &out}

	exchange := func(headers string) {
		t.Helper()
		io.WriteString(&trace, ucrtURL+"\n----------REQUEST END----------\n---------RESPONSE START---------\n"+headers+"\n----------RESPONSE END----------\n")
		trace.summary(&out)
	}

	exchange("HTTP Status Code: 400\nContent-Length: 0\nX-Apple-Error-Id: PRIVATE")

	if trace.latestOutcome != "bad_request_empty" || !trace.latestAppleError || strings.Contains(out.String(), "PRIVATE") {
		t.Fatal(out.String())
	}

	exchange("HTTP Status Code: 429\nRetry-After: PRIVATE")

	if trace.latestOutcome != "rate_limited" || trace.latestAppleError || !trace.latestRetry || strings.Contains(out.String(), "PRIVATE") {
		t.Fatal(out.String())
	}

	exchange("HTTP Status Code: 200")

	if trace.latestOutcome != "http_success_unverified" || trace.latestRetry {
		t.Fatal(out.String())
	}

	io.WriteString(&trace, ucrtURL+"\n")

	if trace.ucrtHTTP != 0 || trace.latestOutcome != "awaiting_response" {
		t.Fatal("stale response")
	}
}

func TestGuestSessionReport(t *testing.T) {
	dir := t.TempDir()

	var b bootEvidence

	io.WriteString(&b, "VMApple | boot attempt=1 trial=true\nVMApple | guest lifecycle window_reaped=5 window_signaled=2 reboot_requests=0\nVMApple | boot attempt=2 trial=true\n")

	if b.diagnostics.lifecycle {
		t.Fatal("previous boot leaked")
	}

	io.WriteString(&b, "VMApple | TCP pending repeat_after_reply=7 guest_rst=1 wrong_ack=0 first_reply_ge_1s=2\nVMApple | guest SO_ERROR clear=2 timeout=4 refused=1 reset=0 other=3 (all sockets)\nVMApple | guest lifecycle window_reaped=2 window_signaled=1 reboot_requests=0\nVMApple | PVG requested=62 negotiated=0 fifo_requested=false iosurface_ring=true efi_writes=0\nVMApple | framebuffer summary pngs=5 gfx_accesses=6 iosurface_accesses=2 display_backend=PE_Video pvg_channels=0\nVMApple | framebuffer summary pngs=6 gfx_accesses=6 iosurface_accesses=2 display_backend=PRIVATE pvg_channels=4\nVMApple | host stopped VP during shutdown, guest poweroff unconfirmed, both disks flushed\n")

	opts := Options{ProbeRecovery: true}

	err := opts.saveGuestReport(dir, &b, &provisioningTrace{})
	if err != nil {
		t.Fatal(err)
	}

	if opts.saveGuestReport(dir, &b, nil) == nil {
		t.Fatal("overwrote prior report")
	}

	data, err := os.ReadFile(filepath.Join(dir, "provisioning.txt"))
	if err != nil || bytes.Contains(data, []byte("PRIVATE")) {
		t.Fatal(err)
	}

	markers := []string{"disposable=true", "repeat_after_reply=7", "timeout=4", "window_signaled=1", "PVG requested=62", "backend=PE_Video pngs=5", "guest_off=false host_stop=true flushed=true", "last_outcome=unseen"}

	for _, marker := range markers {
		if !strings.Contains(string(data), marker) {
			t.Fatal(marker, string(data))
		}
	}
}

func TestTrialSectorView(t *testing.T) {
	var p trialISC

	disk := bytes.NewReader(make([]byte, 2048))
	part := bootPartition{"iSC", 512, 1536}
	io.WriteString(&p, "MAGOiSC1")
	p.Write([]byte{1, 0, 0, 0, 0, 0, 0, 0})
	p.Write([]byte{0, 2, 0, 0, 0, 0, 0, 0})

	if p.view(disk, part) != nil {
		t.Fatal("truncated")
	}

	p.Write(bytes.Repeat([]byte{7}, 512))

	v := p.view(disk, part)
	if v == nil {
		t.Fatal("missing overlay")
	}

	buf := make([]byte, 514)
	n, err := v.ReadAt(buf, 511)

	if err != nil || n != 514 || buf[0] != 0 || buf[513] != 0 || !bytes.Equal(buf[1:513], p.data[24:]) {
		t.Fatal("edge read", n, err)
	}

	p.data[17] = 6

	if p.view(disk, part) != nil {
		t.Fatal("outside iSC")
	}

	p.data[17] = 2
	p.data[16] = 1

	if p.view(disk, part) != nil {
		t.Fatal("unaligned")
	}
}

func TestProbeReports(t *testing.T) {
	var b bootEvidence

	io.WriteString(&b, "VMApple | UCRT endpoint dns_questions=7 tls_name_hints=3\nVMApple | TCP probes minimal_syn=5 client_hello=2 server_hello=1 alert=0\nVMApple | WindowServer events pthread_kill=1 kill=2 terminate=0 payload=1 reaped_abrt=3\nVMApple | PVG drains=56 gfx_irq=29 iosfc_irq=3 painted=4 failed=0\nVMApple | framebuffer summary pngs=6 gfx_accesses=6 iosurface_accesses=2 display_backend=PVG pvg_painted=4\n")

	var out bytes.Buffer

	b.report(nil, &out)

	expected := []string{"dns_questions=7 tls_name_hints=3", "client_hello=2 server_hello=1", "reaped_abrt=3", "gfx_irq=29", "backend=PVG pngs=6 pvg_painted=4"}

	for _, want := range expected {
		if !strings.Contains(out.String(), want) {
			t.Fatal(out.String())
		}
	}
}

func TestProvisionSnapshotIsolation(t *testing.T) {
	var (
		b   bootEvidence
		buf bytes.Buffer
	)

	lines := []string{
		"Vulkan probe readback=true device_type=4 api=1",
		"PVG FIFO kicks=7 advances=5 sampled=7 decode_errors=0 producer=80 consumer=80 stamp_writes=2 updates=0 denied=0",
		"PVG mapper published=2 register_reads=3 kva_reads=4 misses=0",
		"WindowServer trace frames=8 resolved=6 reasons=1 stderr=0",
		"UCRT DNS answers=2 empty=0 errors=0",
		"provisioning calls activation443=1 errors=0 policy443=0 errors=0",
		"TCP assist tx_negotiated=true tx_completed=1 tx_rejected=0 rx_partial=1 unchanged=0 swapped=1 changed=0 remapped=0",
	}

	for _, line := range lines {
		b.observe([]byte("VMApple | " + line + " PRIVATE"))
	}

	b.observe([]byte("VMApple | PVG FIFO kicks=999"))
	b.diagnostics.report(&buf)

	if strings.Count(buf.String(), "VMApple | ") != 7 || strings.Contains(buf.String(), "PRIVATE") || strings.Contains(buf.String(), "999") {
		t.Fatal(buf.String())
	}

	b.observe([]byte("VMApple | boot attempt=2"))
	buf.Reset()
	b.diagnostics.report(&buf)

	if buf.Len() != 0 {
		t.Fatal(buf.String())
	}
}

func TestSerialPolicyMilestones(t *testing.T) {
	trace := provisioningTrace{warnings: io.Discard}
	io.WriteString(&trace, "UCRT is missing.\nIssuing DCRT request\nentering ramrod_generate_default_local_policy\nSkipping local policy generation.\n")

	if !trace.generator || !trace.missingUCRT || !trace.dcrtAttempt || !trace.warnedSkip || trace.creating || trace.defaultMarker {
		t.Fatal("lost provisioning evidence or treated a skip as success")
	}
}

func TestSplitEvidenceSeparateFromPolicy(t *testing.T) {
	var (
		b   bootEvidence
		buf bytes.Buffer
	)

	steps := []splitEvidenceStep{
		{"TCP split syn=5 established=0 upstream_connected=0 errors=0", "https=waiting_for_guest_ack tbsc=unseen"},
		{"TCP split syn=5 established=2 upstream_connected=0 errors=1", "https=guest_established tbsc=unseen"},
		{"TCP split syn=5 established=2 upstream_connected=1 errors=1", "https=upstream_connected tbsc=unseen"},
		{"TCP relay bytes_out=500 bytes_in=30 client_hello=2 tbsc_hello=1 tbsc_reply=0", "tbsc=client_hello"},
		{"TCP relay bytes_out=510 bytes_in=300 client_hello=2 tbsc_hello=1 tbsc_reply=1", "tbsc=reply_bytes"},
		{"PVG mapping mapped=2 released=2 refused=0 fragmented=0 bad_release=0 root_stamp=1792 expected=1792 info_nonempty=true", "info_nonempty=true"},
		{"WindowServer diagnosis cache_frames=12 repeated_stacks=10 unresolved=4", "repeated_stacks=10"},
		{"PVG events mapping=1 stamp=2 device_info=3 other=4", "device_info=3"},
	}

	for _, step := range steps {
		io.WriteString(&b, "VMApple | "+step.input+" PRIVATE\n")
		buf.Reset()
		b.diagnostics.report(&buf)

		if !strings.Contains(buf.String(), step.want) || strings.Contains(buf.String(), "PRIVATE") {
			t.Fatal(buf.String())
		}
	}

	b.observe([]byte("VMApple | boot attempt=2"))
	buf.Reset()
	b.diagnostics.report(&buf)

	if buf.Len() != 0 {
		t.Fatal(buf.String())
	}
}

func TestBootStartupStages(t *testing.T) {
	var (
		b   bootEvidence
		out bytes.Buffer
	)

	lines := []string{
		"link tx arp=0 ipv4=0 ipv6=4 other=0 discover=0 request=0 offer=0 ack=0 PRIVATE",
		"PVG pacing hz=12 ticks=120 doorbells=60 fault_reads=0 firmware=2 early=3 product=0",
		"PVG copy calls=20 unchanged=20 painted=0 failed=0 denied=0 headless=0 width=1920 height=1080",
		"PVG state online=true channels=4 mappings=8 epochs=6 boundary=false retained=false unpainted=0 held=0",
		"WindowServer startup proxy=1 exec=0 exec_errors=0 last_errno=0 entries=0 reaped=0 abrt=0",
		"WindowServer spaces=0 exit_requests=0 abort_requests=0",
		"link tx arp=0 ipv4=1 ipv6=4 other=0 discover=1 request=1 offer=1 ack=PRIVATE",
	}

	for _, line := range lines {
		b.observe([]byte("VMApple | " + line))
	}

	b.report(nil, &out)

	wants := []string{"stage=no_ipv4_tx", "stage=online_before_first_boundary", "stage=proxy_without_entry", "calls=20 unchanged=20", "hz=12 ticks=120"}

	for _, want := range wants {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %s in %s", want, out.String())
		}
	}

	if strings.Contains(out.String(), "PRIVATE") {
		t.Fatal("untrusted detail")
	}

	b.observe([]byte("VMApple | boot attempt=2 trial=true"))
	out.Reset()
	b.report(nil, &out)

	if strings.Contains(out.String(), "stage=") {
		t.Fatal(out.String())
	}
}
