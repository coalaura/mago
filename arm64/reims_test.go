package arm64

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coalaura/mago/internal/host"
)

func TestReimsReport(t *testing.T) {
	input := `OFF present_capture FAIL mid=4 1920x1080 gen=180 reason=no_resident_content present_mapping=4 frame_mapping=0 t=300
present capture fail mid=4 1920x1080 gen=180 keep_prior=0 pages=100 mapped=1 fmt=0x40 t=301
OFF present_capture FAIL mid=4 reason=no_resident_content present_mapping=4 frame_mapping=0 t=350
linux_m2v_draw reason=draw_prepare_pipeline_missing task=123 t=366
draw_encode_fail reason=PRIVATE class=missing_mtlb
PRIVATE reason=credential t=369
linux_clear_store draws_skipped reason=draws_skipped_after_engine_refusal pipe=88 refused_by=m2v_fragment_translate mid=3 t=375
`
	got := reimsReport(strings.NewReader(input))

	expected := []string{"records=7 read_error=false", "refused_by=m2v_fragment_translate count=1", "event=capture_no_resident_content count=2", "event=capture_without_prior count=1", "reason=draw_prepare_pipeline_missing count=1", "class=missing_mtlb count=1", "reason=unclassified count=2"}

	for _, want := range expected {
		if !strings.Contains(got, want+"\n") {
			t.Fatal(got)
		}
	}

	redacted := []string{"PRIVATE", "credential", "mid=", "task=", "pages="}

	for _, bad := range redacted {
		if strings.Contains(got, bad) {
			t.Fatal(got)
		}
	}

	if got != reimsReport(strings.NewReader(input)) {
		t.Fatal("unstable output")
	}

	if !strings.Contains(summarizeReims(t.TempDir()), "unavailable") {
		t.Fatal("missing log reported as zero")
	}

	if !strings.Contains(reimsReport(strings.NewReader(strings.Repeat("x", 5<<20))), "read_error=true") {
		t.Fatal("long record was silently dropped")
	}
}

func TestVerifiedWorker(t *testing.T) {
	dir := t.TempDir()
	self := filepath.Join(dir, "mago-tss49.exe")
	path := filepath.Join(dir, "mago-tss49-vp.exe")
	data := []byte("sample worker")

	sum := host.Digest(data)

	_, err := verifiedWorker(self, sum)
	if err == nil {
		t.Fatal("missing worker accepted")
	}

	err = os.WriteFile(path, data, 0600)
	if err != nil {
		t.Fatal(err)
	}

	got, err := verifiedWorker(self, sum)
	if err != nil || got != path {
		t.Fatal(got, err)
	}

	_, err = verifiedWorker(self, host.Digest(nil))
	if err == nil {
		t.Fatal("wrong worker accepted")
	}
}

func TestReimsLogName(t *testing.T) {
	name := reimsLogName("")
	if name != "tss62-reims-pvg-fail.log" {
		t.Fatal(name)
	}

	name = reimsLogName("split")
	if name != "tss49-reims-pvg-fail.log" {
		t.Fatal(name)
	}
}

func TestTSS50LocalDetailsStayLocal(t *testing.T) {
	input := `OFF tss50_start schema=1
OFF tss50_type9 occurrence=1 slot=1 prefix_hex=badcafe slot_state=absent
OFF tss50_type9 occurrence=2 slot_state=PRIVATE
OFF tss50_publish seq=1 w_map_mask=0x40
OFF tss50_request seq=1 w21=0x1234 type_match=false
OFF tss50_capture seq=1 result=mapper_capture_request_type_mismatch
OFF tss50_drained seq=1 mapping=7 internal=false pages=0
OFF tss50_ring seq=1 consumer_before=0 consumer_after=1
OFF tss50_complete seq=1 misses=0
OFF tss50_capture seq=2 result=accepted
rt_resolve reason=rt_wrong_type object_type=9
mapper_capture_fail reason=mapper_capture_request_type_mismatch
OFF linux_m2v_async done pipe=12 stage=Vertex ok spv=5088
metal_draw mrt_request fail task=1 pipe=12 slots=[8, 9]
`
	got := reimsReport(strings.NewReader(input))
	expected := []string{
		"event=type9_sample count=2",
		"slot_state=absent count=1",
		"slot_state=unclassified count=1",
		"event=tss50_publish count=1",
		"event=tss50_request count=1",
		"event=tss50_drained count=1",
		"event=tss50_ring count=1",
		"event=tss50_complete count=1",
		"event=mapper_capture_accepted count=1",
		"event=mapper_capture_declined count=1",
		"reason=mapper_capture_request_type_mismatch count=1",
		"reason=rt_wrong_type count=1",
		"event=shader_translated count=1",
		"event=mrt_request_failed count=1",
	}

	for _, want := range expected {
		if !strings.Contains(got, want+"\n") {
			t.Fatal(want, got)
		}
	}

	privateFields := []string{"badcafe", "PRIVATE", "w21", "seq=", "mask=", "0x1234", "slot=", "slots=", "mapping=", "pages=", "consumer_before="}

	for _, private := range privateFields {
		if strings.Contains(got, private) {
			t.Fatal(got)
		}
	}
}

func TestTSS51ReimsStages(t *testing.T) {
	input := `OFF tss51_mapper seq=2 layout=x19_w20_x21
OFF tss51_mapper seq=3 layout=x19_w21_x22
OFF tss51_mapper seq=4 layout=PRIVATE
OFF tss51_identity seq=2 mapping=3 owner_match=true
OFF tss51_backing seq=2 resolved=true pages=1
OFF tss51_descriptor result=accepted
OFF tss51_descriptor result=PRIVATE
OFF tss51_target result=built mask=0
OFF tss51_target result=no_primary_identity
OFF tss51_engine result=executed
OFF tss51_engine result=failed
`
	got := reimsReport(strings.NewReader(input))
	expected := []string{
		"mapper_recovery_layout",
		"mapper_standard_layout",
		"mapper_layout_unmatched",
		"tss51_identity",
		"mapper_backing_resolved",
		"type9_accepted",
		"type9_refused",
		"type9_target_built",
		"type9_target_refused",
		"type9_engine_executed",
		"type9_engine_failed",
	}

	for _, label := range expected {
		if !strings.Contains(got, "event="+label+" count=1\n") {
			t.Fatal(label, got)
		}
	}

	if strings.Contains(got, "PRIVATE") || strings.Contains(got, "mapping=") {
		t.Fatal(got)
	}
}

func TestReimsCompactAndSampling(t *testing.T) {
	input := `OFF tss52_plan mapping=1 path=compact result=validated
OFF tss52_plan mapping=2 path=kernel result=validated
OFF tss52_plan mapping=3 path=compact result=PRIVATE
OFF tss52_lifetime mapping=1 result=current
OFF tss52_lifetime mapping=1 result=compact_page_changed
OFF tss52_sample stage=fragment index=3 ref=14 mapping=2 route=bytes
OFF tss52_sample route=guest_runs
OFF tss52_sample route=missing
OFF tss52_sample route=resident
OFF tss52_sample route=PRIVATE
`
	got := reimsReport(strings.NewReader(input))
	labels := []string{"mapper_compact_validated", "mapper_kernel_validated", "mapper_plan_refused",
		"mapper_pages_current", "mapper_pages_revoked", "sample_bytes", "sample_guest_runs",
		"sample_missing", "sample_resident", "sample_unknown"}

	for _, label := range labels {
		if !strings.Contains(got, "event="+label+" count=1\n") {
			t.Fatal(label, got)
		}
	}

	privateFields := []string{"PRIVATE", "mapping=", "ref=", "index="}

	for _, private := range privateFields {
		if strings.Contains(got, private) {
			t.Fatal(got)
		}
	}
}

func TestReimsFrameProbesStayLocal(t *testing.T) {
	input := `OFF tss53_start schema=4
OFF tss53_pixels kind=texture pipe=17 mid=2 result=ok rgba_hash=PRIVATE rgb_nz=271 rgb_box=PRIVATE
OFF tss53_pixels kind=draw result=ok rgb_nz=0 alpha_nz=5
OFF tss53_pixels kind=present result=read_failed error=PRIVATE
OFF tss53_compositor task_ids=PRIVATE
OFF tss53_property shape=aligned first_le=PRIVATE
OFF tss53_property shape=short
OFF tss53_draw fragment_bindings=PRIVATE
OFF tss53_rejected ch=4 opcode=0xa
OFF tss53_dump file=PRIVATE result=saved
OFF tss53_pixels kind=PRIVATE result=ok
`
	got := reimsReport(strings.NewReader(input))
	labels := []string{"tss53_start", "texture_probe_content", "draw_probe_black", "present_probe_unavailable", "tss53_compositor", "display_property_aligned", "display_property_short", "tss53_draw", "tss53_rejected", "pixel_dump_saved", "pixel_probe_unknown"}

	for _, label := range labels {
		if !strings.Contains(got, "event="+label+" count=1\n") {
			t.Fatal(label, got)
		}
	}

	privateFields := []string{"PRIVATE", "mid=", "pipe=", "opcode=", "rgba_hash=", "file="}

	for _, private := range privateFields {
		if strings.Contains(got, private) {
			t.Fatal(got)
		}
	}
}

func TestReimsStartupReport(t *testing.T) {
	input := `OFF tss54_start schema=5
OFF tss54_subscription change=1 site=mask readable=true mask=0xc vbl=false present=false online=true offline=true
OFF tss54_subscription readable=false vbl=false present=false
OFF tss54_subscription readable=true vbl=true present=true
OFF tss54_display site=ack index=PRIVATE
OFF tss54_task event=define task=PRIVATE
OFF tss54_task event=definePRIVATE
OFF tss54_surface event=bind ref=PRIVATE
OFF tss54_property stage=identity stamp=PRIVATE
OFF tss54_property stage=executed stamp=PRIVATE
OFF tss54_property stage=unsupported stamp=PRIVATE
`
	got := reimsReport(strings.NewReader(input))
	labels := []string{"tss54_start", "subscription_no_vbl_or_present", "subscription_unreadable", "subscription_vbl_present", "display_snapshot_ack", "task_define", "task_unknown", "surface_bind", "display_property_identity", "display_property_executed", "display_property_unsupported"}

	for _, label := range labels {
		if !strings.Contains(got, "event="+label+" count=1\n") || strings.Contains(got, "PRIVATE") {
			t.Fatal(label, got)
		}
	}
}

func TestStartupCheckpoints(t *testing.T) {
	b := bootEvidence{windowSummary: true}
	d := &b.diagnostics
	window := "VMApple | TSS54 WindowServer requests=1 setexec=1 errors=0 pid_matches=1 proxy_exits=0 candidate_calls=27"
	recovery := "VMApple | TSS54 Recovery requests=3 entries=2 errors=1 exits=0 candidate_calls=12 service_errors=1 pending=2 evicted=0"

	d.observe([]byte(window + " PRIVATE"))
	d.observe([]byte(recovery + " PRIVATE"))

	var out strings.Builder

	d.report(&out)

	if strings.Contains(out.String(), "PRIVATE") || !strings.Contains(out.String(), window) || !strings.Contains(out.String(), recovery) {
		t.Fatal(out.String())
	}

	check := func(want string) {
		t.Helper()
		out.Reset()
		b.checkpoints(&out)

		if !strings.Contains(out.String(), "WindowServer stage="+want+" ") {
			t.Fatal(want, out.String())
		}
	}

	check("pid_match_without_entry")
	d.observe([]byte(strings.Replace(window, "proxy_exits=0", "proxy_exits=1", 1)))
	check("proxy_exit_after_request")
	d.observe([]byte(strings.Replace(window, "errors=0", "errors=2", 1)))
	check("launch_error")
	b.windowSpaces = 1
	check("entry_observed")
}

func TestRecoveryIPCAndNetworkReport(t *testing.T) {
	var b bootEvidence

	rows := []string{
		"TSS55 net_services calls=6 sockets=3 ioctls=1 errors=0",
		"TSS55 IPC reads=11 writes=5 unix_connects=2 errors=0 pending=2 pending_reads=1 unix_reads=1 oldest=45000",
		"TSS55 sessions daemon=1 ui=0 activation=0 policy=0 network=1 display=1 unknown=20 rotated=9",
		"TSS55 lifecycle calls=51 returns=49 mach=3 wait_results=1 nonzero=1 missed=0 at=9000",
		"TSS55 NIC ready=1 rx_enabled=1 tx_enabled=1 mac_reads=2 link_reads=1 rx_kicks=1 tx_kicks=0 tx_chains=0",
		"TSS55 rings readable=3 rx_pending=256 tx_pending=1 faults=0 resets=1 early_kicks=0",
	}

	for _, row := range rows {
		b.observe([]byte("VMApple | " + row + " PRIVATE"))
	}

	b.observe([]byte("VMApple | tss55_ipc phase=begin seq=1 fd=PRIVATE"))
	b.observe([]byte("VMApple | TSS55 IPC reads=2 writes=PRIVATE"))

	var out strings.Builder

	b.diagnostics.report(&out)

	for _, row := range rows {
		if !strings.Contains(out.String(), row+"\n") || strings.Contains(out.String(), "PRIVATE") {
			t.Fatal(row, out.String())
		}
	}

	check := func(stage string) {
		t.Helper()
		out.Reset()
		b.checkpoints(&out)

		if !strings.Contains(out.String(), "stage="+stage+" ") {
			t.Fatal(stage, out.String())
		}
	}

	check("daemon_seen_unpaired_unix_read")
	check("tx_posted_no_kick")
	b.observe([]byte("VMApple | " + strings.Replace(rows[5], "tx_pending=1", "tx_pending=0", 1)))
	check("rx_posted_no_tx")
	b.observe([]byte("VMApple | " + strings.Replace(rows[5], "readable=3", "readable=1", 1)))
	check("indices_unavailable")
	b.observe([]byte("VMApple | " + strings.Replace(rows[2], "ui=0", "ui=1", 1)))
	check("ui_entry")
	b.observe([]byte("VMApple | boot attempt=2"))
	out.Reset()
	b.checkpoints(&out)

	if out.Len() != 0 {
		t.Fatal(out.String())
	}
}

func TestPostPresentActivity(t *testing.T) {
	input := `OFF tss54_task event=define task=PRIVATE
OFF present_content mid=PRIVATE rgb_nz=271
OFF tss54_surface event=map
OFF tss54_task event=define
OFF present_content rgb_nz=PRIVATE
OFF present_content rgb_nz=14532
`

	got := reimsReport(strings.NewReader(input))
	if !strings.Contains(got, "tasks_after_first=1 maps_after_first=1 pixel_counts=2 min_nonblack=271 max_nonblack=14532") || strings.Contains(got, "PRIVATE") {
		t.Fatal(got)
	}
}

func TestRecoverySocketAndSecurityReport(t *testing.T) {
	var b bootEvidence

	rows := []string{
		"TSS56 socket connects=1 byte_reads=1 pending=1 received=0 eof=0 accepts=1 writes=0 oldest_ms=30000",
		"TSS56 security entries=2 exits=1 nonzero=1 calls=18 daemon_calls=82 errors=2 pending=1",
		"TSS56 interface media=2 unsupported=1 en_media=1 en_unsupported=0 en_flags=1 en_up=1 en_active=1",
		"TSS56 dependencies jobs=105 forks=2 parents=110 waits=3 imports=1 milestones=8",
		"TSS56 config mac_total=1 link_total=1 before_ready=1 resets=2",
	}

	for _, row := range rows {
		b.observe([]byte("VMApple | " + row + " PRIVATE"))
	}

	b.observe([]byte("VMApple | tss56_launch seq=4 action=PRIVATE"))
	b.observe([]byte("VMApple | TSS56 socket connects=0 byte_reads=PRIVATE"))

	var out strings.Builder

	b.diagnostics.report(&out)

	for _, row := range rows {
		if !strings.Contains(out.String(), row+"\n") || strings.Contains(out.String(), "PRIVATE") {
			t.Fatal(row, out.String())
		}
	}

	check := func(want string) {
		t.Helper()
		out.Reset()
		b.checkpoints(&out)

		if !strings.Contains(out.String(), "stage="+want+" ") {
			t.Fatal(out.String())
		}
	}

	check("byte_read_pending")
	check("cli_call_pending")
	b.observe([]byte("VMApple | " + strings.Replace(rows[0], "pending=1 received=0", "pending=0 received=1", 1)))
	check("byte_received")
	b.observe([]byte("VMApple | " + strings.Replace(rows[0], "pending=1 received=0 eof=0", "pending=0 received=0 eof=1", 1)))
	check("eof_observed")
	b.observe([]byte("VMApple | " + strings.Replace(rows[1], "pending=1", "pending=0", 1)))
	check("cli_exit_unobserved")
	b.observe([]byte("VMApple | boot attempt=2"))
	out.Reset()
	b.checkpoints(&out)
	b.diagnostics.report(&out)

	if strings.Contains(out.String(), "TSS56") || strings.Contains(out.String(), "stage=") {
		t.Fatal(out.String())
	}
}

func TestScheduleAndKeychainReport(t *testing.T) {
	var (
		b   bootEvidence
		out strings.Builder
	)

	rows := []string{
		"TSS57 schedule post=1 ms=1900 user=3000 window=2900 network=0 helpers=10 switches=6 exec=0",
		"TSS57 timers post=1 physical=4 virtual=3 phys_ack=4 virt_ack=3 phys_eoi=4 virt_eoi=3 irqs=12",
		"TSS57 interrupt post=1 gfx_ack=4 gfx_eoi=4 surface_ack=1 surface_eoi=1 other_ack=0 other_eoi=0 untracked=0",
		"TSS57 keychain checks=1 lists=0 create_requests=0 missing_status=0 accepts=0 closes=0 waits=1 shell_waits=1",
		"TSS57 logger entries=1 exits=0 pending=1",
		"TSS57 pacing ticks=10 wakes=20 wake_only=14 late=0 max_late_us=30 service_us=120 max_service_us=90 burst=2",
		"TSS57 preview submitted=17 checked=2 mismatch=0 visible=2 dark=0 width=1024 height=576",
	}

	for _, row := range rows {
		b.observe([]byte("VMApple | " + row + " PRIVATE"))
	}

	b.observe([]byte("VMApple | TSS57 schedule post=0 ms=PRIVATE"))
	b.observe([]byte("VMApple | tss57_helper seq=1 action=PRIVATE"))
	b.diagnostics.report(&out)

	for _, row := range rows {
		if !strings.Contains(out.String(), row+"\n") || strings.Contains(out.String(), "PRIVATE") {
			t.Fatal(row, out.String())
		}
	}

	check := func(row, stage string) {
		t.Helper()
		b.observe([]byte("VMApple | " + row))
		out.Reset()
		b.checkpoints(&out)

		if !strings.Contains(out.String(), "stage="+stage+" ") || !strings.Contains(out.String(), "network_execution=false helper_execution=true") {
			t.Fatal(out.String())
		}
	}

	check("TSS56 socket connects=1 byte_reads=1 pending=1 received=0 eof=0 accepts=0 writes=0 oldest_ms=30000", "script_wait_and_logger_pending")
	check("TSS57 logger entries=1 exits=1 pending=0", "script_wait_observed")
	check("TSS56 socket connects=1 byte_reads=1 pending=0 received=0 eof=1 accepts=0 writes=0 oldest_ms=0", "socket_eof_observed")
	b.observe([]byte("VMApple | boot attempt=2"))
	out.Reset()
	b.checkpoints(&out)
	b.diagnostics.report(&out)

	if strings.Contains(out.String(), "TSS57") || strings.Contains(out.String(), "after PVG") || strings.Contains(out.String(), "keychain stage") {
		t.Fatal(out.String())
	}
}

func TestPressureReport(t *testing.T) {
	var (
		b   bootEvidence
		out strings.Builder
	)

	rows := []string{
		"TSS58 pressure send118=1 sent=1 pending=1 oldest_ms=1 slow=1 timeouts=1 max_ms=1 syslog_recv118=1",
		"TSS58 syslog reads=1 writes=1 bytes=1 syncs=1 errors=1 slow=1 peak_ms=1",
		"TSS58 dispatch irq_pending=1 irq_returns=1 longest_ms=1 requests=1 attempts=1 replies=1 unreadable=1",
		"TSS58 lifecycle key_enoent=1 key_open=1 key_creat=1 done_ok=1 done_creat=1 socket_eof=1",
		"TSS58 rootio reads=1 writes=1 syncs=1 read_us=1 write_us=1 sync_us=1 peak_us=1 over10ms=1",
		"TSS58 graphics poll_us=1 drain_us=1 copy_us=1 peak_drain_us=1 drains=1 copies=1",
		"TSS58 preview identical=1 skipped=1 conversions=1 compare_us=1 convert_us=1 offered=1 dropped=1",
	}

	for _, row := range rows {
		b.observe([]byte("VMApple | " + row + " PRIVATE"))
	}

	b.observe([]byte("VMApple | TSS58 pressure send118=22 sent=PRIVATE"))
	b.observe([]byte("VMApple | tss58_receive PRIVATE"))
	b.diagnostics.report(&out)
	b.checkpoints(&out)

	for _, row := range rows {
		if !strings.Contains(out.String(), row+"\n") || strings.Contains(out.String(), "PRIVATE") {
			t.Fatal(row, out.String())
		}
	}

	if !strings.Contains(out.String(), "marker_access=true check_eof=true") || !strings.Contains(out.String(), "send118_pending=1 send_timeouts=1 syslog_receives=1") {
		t.Fatal(out.String())
	}

	b.observe([]byte("VMApple | boot attempt=2"))
	out.Reset()
	b.checkpoints(&out)
	b.diagnostics.report(&out)

	if strings.Contains(out.String(), "TSS58") || strings.Contains(out.String(), "marker_access=") || strings.Contains(out.String(), "send118_pending=") {
		t.Fatal(out.String())
	}
}

func TestRecoveryProbeReport(t *testing.T) {
	var (
		b   bootEvidence
		out strings.Builder
	)

	rows := []string{
		"TSS62 budget hz=1 deferred=1 replaced=1 flushed=1 fallback=1 pending=1 epochs=1 painted=1",
		"TSS62 clock host_ms=1 guest_us=1 service_us=1 user=1 gfx_irq=1 deadlines=1 late=1 switches=1",
		"TSS62 delivery gfx_ws=1 gfx_focus=1 gfx_other=1 gfx_batch=1 gfx_peak_us=1 user_per_gfx=1",
		"TSS62 timer timer_ws=1 timer_focus=1 timer_other=1 timer_batch=1 timer_peak_us=1",
		"TSS62 interface config_en=1 set_flags=1 set_up=1 set_addr=1 errors=1 slow=1",
		"TSS62 ipc headers=1 local_matches=1 unreadable=1 agent_eof=1 opens=1 open_errors=1 chooser_roundtrips=1",
		"TSS62 chooser first_candidate=1 later_draws=1 later_presents=1",
		"TSS62 waits terminated=1 parked=1 tls_changes=1 event_slow=1 other_slow=1 unmatched=1",
		"TSS62 agent calls=1 main=1 returns=1 slow=1 pending=1 max_pending_ms=1",
		"TSS62 launch attempts=1 returns=1 failures=1 children=1 chooser_requests=1 apfs_entries=1 lockout_entries=1",
		"TSS61 receiver threads=1 rearmed=1 pending=1 gap_ms=1 max_rearm_ms=1",
		"TSS61 writer threads=1 fd_events=1 unknown_writes=1 pending_ms=1",
		"TSS61 waits slow=1 undispatched=1 oldest_ms=1 since_dispatch_ms=1 unmatched=1",
		"TSS61 chain children=1 lists=1 list_ok=1 list_failed=1 waits=1 security118=1 oldest_ms=1 socket_ms=1",
		"TSS61 display ms=1 painted=1 compared=1 identical=1 service_us=1 gfx_irq=1 surface_irq=1 draws=1",
		"TSS60 renderer maps=1 draws=1 presents=1 pipe20_ok=1 pipe20_failed=1 mrt_fetch_ok=1 mrt_fetch_failed=1",
		"TSS60 chooser entries=1 main_calls=1 log118=1 log_returns=1 log_pending=1 waits=1 wait_returns=1 ws_candidates=1",
		"TSS60 syslog rx=1 rx_returns=1 rx_pending=1 writes=1 write_returns=1 write_pending=1",
		"TSS60 dispatch threads=1 switches=1 irq_resumes=1 peak_irq_ms=1 outstanding_irq_ms=1 dropped=1",
		"TSS60 interval post=1 ms=1 user=1 window=1 window_bp=1 syslog=1 chooser=1",
		"TSS59 scheduler post=1 context_changes=1 deadlines=1 late_1ms=1 max_guest_late_us=1 max_host_ack_us=1",
		"TSS59 logging tracked=1 switches=1 lost=1 rx_seen=1 rx_idle_ms=1 write_seen=1 write_idle_ms=1",
		"TSS59 agent entries=1 calls=1 returns=1 errors=1 mach=1 ws_candidates=1 logs=1 exits=1",
		"TSS59 carrier deferred=1 generation=1 up=1 notified=1 acknowledged=1 irq_pending=1 gen_reads=1 intx_masked=1",
	}

	for _, row := range rows {
		b.observe([]byte("VMApple | " + row + " PRIVATE"))
	}

	b.observe([]byte("VMApple | TSS62 budget hz=99 deferred=PRIVATE"))
	b.observe([]byte("VMApple | tss62_receive image=PRIVATE"))
	b.observe([]byte("VMApple | TSS61 receiver threads=99 rearmed=PRIVATE"))
	b.observe([]byte("VMApple | tss61_fd fd=5 backing=PRIVATE"))
	b.observe([]byte("VMApple | TSS60 chooser entries=99 main_calls=PRIVATE"))
	b.observe([]byte("VMApple | TSS59 agent entries=99 calls=PRIVATE"))
	b.diagnostics.report(&out)
	b.checkpoints(&out)

	for _, row := range rows {
		if !strings.Contains(out.String(), row+"\n") || strings.Contains(out.String(), "PRIVATE") {
			t.Fatal(row, out.String())
		}
	}

	if !strings.Contains(out.String(), "agent entered=true") || !strings.Contains(out.String(), "notification sent=true isr_read=true") {
		t.Fatal(out.String())
	}

	b.observe([]byte("VMApple | boot attempt=2"))
	out.Reset()
	b.checkpoints(&out)
	b.diagnostics.report(&out)

	privateMarkers := []string{"TSS62", "TSS61", "TSS60", "TSS59", "agent entered="}

	for _, private := range privateMarkers {
		if strings.Contains(out.String(), private) {
			t.Fatal(out.String())
		}
	}
}

func TestReimsCostsAndPixelMilestone(t *testing.T) {
	cost := "tss59_cost drains=1024 packets=8 decode_us=500 submits=2 submit_us=1 fences=3 fence_us=5 max_fence_us=2 map_us=7 readbacks=20 readback_us=21 reused=19 present_us=55 max_present_us=44 inclusive=1"
	input := "OFF " + cost + " PRIVATE\nOFF tss59_cost drains=9999 PRIVATE\nOFF present_content rgb_nz=333 t=53\nOFF present_content rgb_nz=1200 t=91\nOFF present_content rgb_nz=7000 t=192\n"
	out := reimsReport(strings.NewReader(input))

	if !strings.Contains(out, cost+"\n") || !strings.Contains(out, "first_over_1024 sample=2 reims_ms=91") || strings.Contains(out, "PRIVATE") {
		t.Fatal(out)
	}
}

func TestReimsRGBA16FLastCompleteSample(t *testing.T) {
	sample := "tss60_rgba16f reused=29 fallback=2"
	input := strings.Join([]string{
		"OFF tss60_rgba16f reused=1 fallback=0 t=1",
		"OFF " + sample + " PRIVATE t=43",
		"OFF tss60_rgba16f reused=88",
		"OFF tss60_rgba16f reused=89 fallback=3PRIVATE",
		"OFF tss60_rgba16f other=90 fallback=2",
		"OFF tss60_rgba16f reused=91 fallback=18446744073709551616",
	}, "\n")

	out := reimsReport(strings.NewReader(input))
	if !strings.Contains(out, "VMApple | "+sample+"\n") || strings.Contains(out, "PRIVATE") {
		t.Fatal(out)
	}
}
