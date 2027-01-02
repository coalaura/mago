package arm64

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	budget62Format          = "TSS62 budget hz=%d deferred=%d replaced=%d flushed=%d fallback=%d pending=%d epochs=%d painted=%d"
	clock62Format           = "TSS62 clock host_ms=%d guest_us=%d service_us=%d user=%d gfx_irq=%d deadlines=%d late=%d switches=%d"
	delivery62Format        = "TSS62 delivery gfx_ws=%d gfx_focus=%d gfx_other=%d gfx_batch=%d gfx_peak_us=%d user_per_gfx=%d"
	timer62Format           = "TSS62 timer timer_ws=%d timer_focus=%d timer_other=%d timer_batch=%d timer_peak_us=%d"
	interface62Format       = "TSS62 interface config_en=%d set_flags=%d set_up=%d set_addr=%d errors=%d slow=%d"
	ipc62Format             = "TSS62 ipc headers=%d local_matches=%d unreadable=%d agent_eof=%d opens=%d open_errors=%d chooser_roundtrips=%d"
	chooser62Format         = "TSS62 chooser first_candidate=%d later_draws=%d later_presents=%d"
	waits62Format           = "TSS62 waits terminated=%d parked=%d tls_changes=%d event_slow=%d other_slow=%d unmatched=%d"
	agent62Format           = "TSS62 agent calls=%d main=%d returns=%d slow=%d pending=%d max_pending_ms=%d"
	launch62Format          = "TSS62 launch attempts=%d returns=%d failures=%d children=%d chooser_requests=%d apfs_entries=%d lockout_entries=%d"
	receiver61Format        = "TSS61 receiver threads=%d rearmed=%d pending=%d gap_ms=%d max_rearm_ms=%d"
	writer61Format          = "TSS61 writer threads=%d fd_events=%d unknown_writes=%d pending_ms=%d"
	waits61Format           = "TSS61 waits slow=%d undispatched=%d oldest_ms=%d since_dispatch_ms=%d unmatched=%d"
	chain61Format           = "TSS61 chain children=%d lists=%d list_ok=%d list_failed=%d waits=%d security118=%d oldest_ms=%d socket_ms=%d"
	display61Format         = "TSS61 display ms=%d painted=%d compared=%d identical=%d service_us=%d gfx_irq=%d surface_irq=%d draws=%d"
	renderer60Format        = "TSS60 renderer maps=%d draws=%d presents=%d pipe20_ok=%d pipe20_failed=%d mrt_fetch_ok=%d mrt_fetch_failed=%d"
	chooser60Format         = "TSS60 chooser entries=%d main_calls=%d log118=%d log_returns=%d log_pending=%d waits=%d wait_returns=%d ws_candidates=%d"
	syslog60Format          = "TSS60 syslog rx=%d rx_returns=%d rx_pending=%d writes=%d write_returns=%d write_pending=%d"
	dispatch60Format        = "TSS60 dispatch threads=%d switches=%d irq_resumes=%d peak_irq_ms=%d outstanding_irq_ms=%d dropped=%d"
	interval60Format        = "TSS60 interval post=%d ms=%d user=%d window=%d window_bp=%d syslog=%d chooser=%d"
	scheduler59Format       = "TSS59 scheduler post=%d context_changes=%d deadlines=%d late_1ms=%d max_guest_late_us=%d max_host_ack_us=%d"
	logging59Format         = "TSS59 logging tracked=%d switches=%d lost=%d rx_seen=%d rx_idle_ms=%d write_seen=%d write_idle_ms=%d"
	agent59Format           = "TSS59 agent entries=%d calls=%d returns=%d errors=%d mach=%d ws_candidates=%d logs=%d exits=%d"
	carrier59Format         = "TSS59 carrier deferred=%d generation=%d up=%d notified=%d acknowledged=%d irq_pending=%d gen_reads=%d intx_masked=%d"
	pressure58Format        = "TSS58 pressure send118=%d sent=%d pending=%d oldest_ms=%d slow=%d timeouts=%d max_ms=%d syslog_recv118=%d"
	syslog58Format          = "TSS58 syslog reads=%d writes=%d bytes=%d syncs=%d errors=%d slow=%d peak_ms=%d"
	dispatch58Format        = "TSS58 dispatch irq_pending=%d irq_returns=%d longest_ms=%d requests=%d attempts=%d replies=%d unreadable=%d"
	lifecycle58Format       = "TSS58 lifecycle key_enoent=%d key_open=%d key_creat=%d done_ok=%d done_creat=%d socket_eof=%d"
	rootio58Format          = "TSS58 rootio reads=%d writes=%d syncs=%d read_us=%d write_us=%d sync_us=%d peak_us=%d over10ms=%d"
	graphics58Format        = "TSS58 graphics poll_us=%d drain_us=%d copy_us=%d peak_drain_us=%d drains=%d copies=%d"
	preview58Format         = "TSS58 preview identical=%d skipped=%d conversions=%d compare_us=%d convert_us=%d offered=%d dropped=%d"
	schedule57Format        = "TSS57 schedule post=%d ms=%d user=%d window=%d network=%d helpers=%d switches=%d exec=%d"
	timers57Format          = "TSS57 timers post=%d physical=%d virtual=%d phys_ack=%d virt_ack=%d phys_eoi=%d virt_eoi=%d irqs=%d"
	interrupt57Format       = "TSS57 interrupt post=%d gfx_ack=%d gfx_eoi=%d surface_ack=%d surface_eoi=%d other_ack=%d other_eoi=%d untracked=%d"
	keychain57Format        = "TSS57 keychain checks=%d lists=%d create_requests=%d missing_status=%d accepts=%d closes=%d waits=%d shell_waits=%d"
	logger57Format          = "TSS57 logger entries=%d exits=%d pending=%d"
	pacing57Format          = "TSS57 pacing ticks=%d wakes=%d wake_only=%d late=%d max_late_us=%d service_us=%d max_service_us=%d burst=%d"
	preview57Format         = "TSS57 preview submitted=%d checked=%d mismatch=%d visible=%d dark=%d width=%d height=%d"
	socket56Format          = "TSS56 socket connects=%d byte_reads=%d pending=%d received=%d eof=%d accepts=%d writes=%d oldest_ms=%d"
	security56Format        = "TSS56 security entries=%d exits=%d nonzero=%d calls=%d daemon_calls=%d errors=%d pending=%d"
	interface56Format       = "TSS56 interface media=%d unsupported=%d en_media=%d en_unsupported=%d en_flags=%d en_up=%d en_active=%d"
	dependencies56Format    = "TSS56 dependencies jobs=%d forks=%d parents=%d waits=%d imports=%d milestones=%d"
	config56Format          = "TSS56 config mac_total=%d link_total=%d before_ready=%d resets=%d"
	netServicesFormat       = "TSS55 net_services calls=%d sockets=%d ioctls=%d errors=%d"
	ipcFormat               = "TSS55 IPC reads=%d writes=%d unix_connects=%d errors=%d pending=%d pending_reads=%d unix_reads=%d oldest=%d"
	sessionsFormat          = "TSS55 sessions daemon=%d ui=%d activation=%d policy=%d network=%d display=%d unknown=%d rotated=%d"
	lifecycleFormat         = "TSS55 lifecycle calls=%d returns=%d mach=%d wait_results=%d nonzero=%d missed=%d at=%d"
	nicFormat               = "TSS55 NIC ready=%d rx_enabled=%d tx_enabled=%d mac_reads=%d link_reads=%d rx_kicks=%d tx_kicks=%d tx_chains=%d"
	ringsFormat             = "TSS55 rings readable=%d rx_pending=%d tx_pending=%d faults=%d resets=%d early_kicks=%d"
	pacingFormat            = "PVG pacing hz=%d ticks=%d doorbells=%d fault_reads=%d firmware=%d early=%d product=%d"
	copyFormat              = "PVG copy calls=%d unchanged=%d painted=%d failed=%d denied=%d headless=%d width=%d height=%d"
	stateFormat             = "PVG state online=%t channels=%d mappings=%d epochs=%d boundary=%t retained=%t unpainted=%d held=%d"
	categoryFormat          = "PVG categories black=%d present=%d mapper=%d vulkan=%d display=%d channel=%d draw=%d other=%d"
	linkFormat              = "link tx arp=%d ipv4=%d ipv6=%d other=%d discover=%d request=%d offer=%d ack=%d"
	flowFormat              = "TCP flow capacity=%d half_open_expired=%d restarted=%d dial_errors=%d relay_errors=%d"
	windowLaunchFormat      = "TSS54 WindowServer requests=%d setexec=%d errors=%d pid_matches=%d proxy_exits=%d candidate_calls=%d"
	recoveryLaunchFormat    = "TSS54 Recovery requests=%d entries=%d errors=%d exits=%d candidate_calls=%d service_errors=%d pending=%d evicted=%d"
	launchFormat            = "WindowServer startup proxy=%d exec=%d exec_errors=%d last_errno=%d entries=%d reaped=%d abrt=%d"
	relayFormat             = "TCP relay bytes_out=%d bytes_in=%d client_hello=%d tbsc_hello=%d tbsc_reply=%d"
	splitFormat             = "TCP split syn=%d established=%d upstream_connected=%d errors=%d"
	windowDiagnosisFormat   = "WindowServer diagnosis cache_frames=%d repeated_stacks=%d unresolved=%d"
	pvgEventsFormat         = "PVG events mapping=%d stamp=%d device_info=%d other=%d"
	pvgMappingFormat        = "PVG mapping mapped=%d released=%d refused=%d fragmented=%d bad_release=%d root_stamp=%d expected=%d info_nonempty=%t"
	tcpAssistFormat         = "TCP assist tx_negotiated=%t tx_completed=%d tx_rejected=%d rx_partial=%d unchanged=%d swapped=%d changed=%d remapped=%d"
	vulkanProbeFormat       = "Vulkan probe readback=%t"
	pvgFIFOFormat           = "PVG FIFO kicks=%d advances=%d sampled=%d decode_errors=%d producer=%d consumer=%d stamp_writes=%d updates=%d denied=%d"
	pvgMapperFormat         = "PVG mapper published=%d register_reads=%d kva_reads=%d misses=%d"
	windowServerTraceFormat = "WindowServer trace frames=%d resolved=%d reasons=%d stderr=%d"
	ucrtDNSFormat           = "UCRT DNS answers=%d empty=%d errors=%d"
	provisioningCallsFormat = "provisioning calls activation443=%d errors=%d policy443=%d errors=%d"
)

// Snapshot counters from one disk boot. Accept only known fields. In
// particular, never forward filenames, process arguments or socket data.
type guestDiagnostics struct {
	logging59, agent59, carrier59                        [8]uint64
	pressure58, lifecycle58                              [8]uint64
	schedule57, keychain57, logger57                     [8]uint64
	socket56, security56                                 [8]uint64
	nic, rings, ipc, sessions                            [8]uint64
	online, boundary, retained                           bool
	proxy, exec, execErrors                              uint64
	windowRequests, launchErrors, pidMatches, proxyExits uint64
	link                                                 [8]uint64

	splitSeen                                           bool
	syn, established, connected, helloFlows, replyFlows uint64
	snapshots                                           [70]string
	endpoint                                            bool
	questions, nameHints                                uint64
	trial                                               string
	probes, termination, render, hasPainted             bool
	minimal, clientHello, serverHello, alerts           uint64
	pthread, kill, terminate, payload, abrt             uint64
	drains, gfxIRQ, surfaceIRQ, painted, failed         uint64
	pending, socket, lifecycle, pvg, frame              bool
	repeats, resets, wrong, slow                        uint64
	clear, timeout, refused, reset, other               uint64
	reaped, signaled, reboots                           uint64
	requested, negotiated, efi, pngs, channels          uint64
	fifo, ring, guestOff, hostStop, flushed             bool
	backend                                             string
}

// Keep only cumulative, fully parsed counters. No untrusted suffixes.
func (d *guestDiagnostics) numeric(line []byte, slot int, format string, count int) ([8]uint64, bool) {
	var (
		values [8]uint64
		args   [8]any
	)

	for index := range count {
		args[index] = &values[index]
	}

	_, err := fmt.Sscanf(string(line), format, args[:count]...)
	if err != nil {
		return values, false
	}

	for index := range count {
		args[index] = values[index]
	}

	d.snapshots[slot] = fmt.Sprintf(format, args[:count]...)

	return values, true
}

func (b *bootEvidence) checkpoints(w io.Writer) {
	d := &b.diagnostics
	if d.snapshots[16] != "" {
		stage := "no_ipv4_tx"

		switch {
		case b.network.lease || d.link[7] > 0:
			stage = "ack_observed"
		case d.link[5] > 0:
			stage = "request_without_ack"
		case d.link[6] > 0:
			stage = "offer_without_request"
		case d.link[4] > 0:
			stage = "discover_without_offer"
		case d.link[1] > 0:
			stage = "ipv4_without_dhcp_exchange"
		}

		fmt.Fprintf(w, "VMApple | network startup stage=%s\n", stage)
	}

	if d.snapshots[14] != "" {
		stage := "waiting_for_online"

		switch {
		case d.boundary && d.retained && d.painted > 0:
			stage = "retained_and_paint_observed"
		case d.boundary && d.retained:
			stage = "retained_without_paint"
		case d.boundary:
			stage = "boundary_without_retained_frame"
		case d.online:
			stage = "online_before_first_boundary"
		}

		fmt.Fprintf(w, "VMApple | PVG startup stage=%s\n", stage)
	}

	if d.snapshots[25] != "" {
		var stage string

		switch {
		case d.nic[0] == 0:
			stage = "transport_not_ready"
		case d.nic[1] == 0 || d.nic[2] == 0:
			stage = "queues_disabled"
		case d.rings[3] > 0:
			stage = "queue_service_error"
		case d.nic[7] > 0:
			stage = "tx_consumed"
		case d.snapshots[26] == "" || d.rings[0] != 3:
			stage = "indices_unavailable"
		case d.rings[2] > 0 && d.nic[6] == 0:
			stage = "tx_posted_no_kick"
		case d.rings[2] > 0:
			stage = "tx_still_pending"
		case d.rings[1] == 0:
			stage = "no_rx_buffers"
		case d.nic[6] > 0:
			stage = "tx_kick_no_chain"
		default:
			stage = "rx_posted_no_tx"
		}

		fmt.Fprintf(w, "VMApple | VirtIO network stage=%s (sampled)\n", stage)
	}

	if d.snapshots[47] != "" && d.logging59[3] != 0 {
		fmt.Fprintf(w, "VMApple | log service receive_idle_ms=%d observed_sends_pending=%d\n", d.logging59[4], d.pressure58[2])
	}

	if d.snapshots[48] != "" {
		fmt.Fprintf(w, "VMApple | Recovery agent entered=%t mach_calls=%d window_candidates=%d exit_requests=%d\n", d.agent59[0] > 0, d.agent59[4], d.agent59[5], d.agent59[7])
	}

	if d.snapshots[49] != "" {
		fmt.Fprintf(w, "VMApple | carrier notification sent=%t isr_read=%t tx_seen=%t\n", d.carrier59[3] > 0, d.carrier59[4] > 0, d.nic[7] > 0)
	}

	if d.snapshots[39] != "" {
		// Different sampling sets. Their difference is not a queue length.
		fmt.Fprintf(w, "VMApple | logging send118_pending=%d send_timeouts=%d syslog_receives=%d\n",
			d.pressure58[2], d.pressure58[5], d.pressure58[7])
	}

	if d.snapshots[42] != "" {
		// A successful O_CREAT can open a pre-existing file.
		fmt.Fprintf(w, "VMApple | keychain evidence validation=%t creation_request=%t list_request=%t marker_access=%t check_eof=%t\n",
			d.keychain57[0] > 0, d.keychain57[2] > 0, d.keychain57[1] > 0, d.lifecycle58[3] > 0, d.lifecycle58[5] > 0)
	}

	if d.snapshots[32] != "" && d.schedule57[0] == 1 {
		// EL0 instruction counts measure observed execution, not run queue state.
		fmt.Fprintf(w, "VMApple | after PVG user_execution=%t window_execution=%t network_execution=%t helper_execution=%t exec_requests=%d\n",
			d.schedule57[2] > 0, d.schedule57[3] > 0, d.schedule57[4] > 0, d.schedule57[5] > 0, d.schedule57[7])
	}

	if d.snapshots[35] != "" {
		stage := "no_validation_observed"

		switch {
		case d.socket56[2] > 0 && d.keychain57[6] > 0 && d.logger57[2] > 0:
			stage = "script_wait_and_logger_pending"
		case d.socket56[2] > 0 && d.keychain57[6] > 0:
			stage = "script_wait_observed"
		case d.socket56[2] > 0:
			stage = "socket_pending"
		case d.socket56[4] > 0:
			stage = "socket_eof_observed"
		case d.keychain57[1] > 0:
			stage = "list_requested"
		case d.keychain57[2] > 0:
			stage = "creation_requested"
		case d.keychain57[0] > 0:
			stage = "validation_requested"
		}

		fmt.Fprintf(w, "VMApple | system keychain stage=%s (observed calls only)\n", stage)
	}

	if d.snapshots[27] != "" {
		stage := "no_connect_observed"

		switch {
		case d.socket56[2] > 0:
			stage = "byte_read_pending"
		case d.socket56[3] > 0:
			stage = "byte_received"
		case d.socket56[4] > 0:
			stage = "eof_observed"
		case d.socket56[1] > 0:
			stage = "read_without_confirmed_byte"
		case d.socket56[0] > 0:
			stage = "connect_without_byte_read"
		}

		fmt.Fprintf(w, "VMApple | recoveryosd socket stage=%s (observed calls only)\n", stage)
	}

	if d.snapshots[28] != "" {
		stage := "no_cli_entry"

		switch {
		case d.security56[6] > 0:
			stage = "cli_call_pending"
		case d.security56[0] > d.security56[1]:
			stage = "cli_exit_unobserved"
		case d.security56[2] > 0:
			stage = "cli_nonzero_observed"
		case d.security56[1] > 0:
			stage = "cli_exit_observed"
		}

		fmt.Fprintf(w, "VMApple | security stage=%s (observed calls only)\n", stage)
	}

	if d.snapshots[23] != "" {
		stage := "no_recognized_entry"

		switch {
		case d.sessions[1] > 0:
			stage = "ui_entry"
		case d.sessions[2] > 0:
			stage = "activation_entry"
		case d.sessions[0] > 0 && d.ipc[6] > 0:
			stage = "daemon_seen_unpaired_unix_read"
		case d.sessions[0] > 0 && d.ipc[5] > 0:
			stage = "daemon_seen_unpaired_read"
		case d.sessions[0] > 0:
			stage = "daemon_entry"
		}

		fmt.Fprintf(w, "VMApple | Recovery session stage=%s (launch and IPC hints only)\n", stage)
	}

	if b.windowSummary {
		stage := "no_entry_observed"

		switch {
		case d.abrt > 0:
			stage = "abort_observed"
		case d.signaled > 0:
			stage = "signal_observed"
		case b.windowSpaces > 0:
			stage = "entry_observed"
		case d.launchErrors > 0:
			stage = "launch_error"
		case d.proxyExits > 0:
			stage = "proxy_exit_after_request"
		case d.pidMatches > 0:
			stage = "pid_match_without_entry"
		case d.execErrors > 0:
			stage = "exec_error"
		case d.exec > 0:
			stage = "exec_without_entry"
		case d.windowRequests > 0:
			stage = "request_without_entry"
		case d.proxy > 0:
			stage = "proxy_without_entry"
		}

		fmt.Fprintf(w, "VMApple | WindowServer stage=%s (launch hints only)\n", stage)
	}
}

func (d *guestDiagnostics) observe(line []byte) {
	if len(line) > 512 || !bytes.HasPrefix(line, []byte("VMApple | ")) {
		return
	}

	line = line[len("VMApple | "):]

	var (
		a uint64
		b uint64
		c uint64
		e uint64
		f uint64
		x bool
		y bool
	)

	var values [9]uint64

	switch {
	case bytes.HasPrefix(line, []byte("PVG pacing ")):
		d.numeric(line, 12, pacingFormat, 7)
	case bytes.HasPrefix(line, []byte("PVG copy ")):
		d.numeric(line, 13, copyFormat, 8)
	case bytes.HasPrefix(line, []byte("PVG state ")):
		var retained bool

		_, err := fmt.Sscanf(string(line), stateFormat, &x, &a, &b, &c, &y, &retained, &e, &f)
		if err == nil {
			d.online = x
			d.boundary = y
			d.retained = retained
			d.snapshots[14] = fmt.Sprintf(stateFormat, x, a, b, c, y, retained, e, f)
		}
	case bytes.HasPrefix(line, []byte("PVG categories ")):
		d.numeric(line, 15, categoryFormat, 8)
	case bytes.HasPrefix(line, []byte("link tx ")):
		counters, ok := d.numeric(line, 16, linkFormat, 8)
		if ok {
			d.link = counters
		}
	case bytes.HasPrefix(line, []byte("TCP flow ")):
		d.numeric(line, 17, flowFormat, 5)
	case bytes.HasPrefix(line, []byte("TSS62 budget ")):
		d.numeric(line, 60, budget62Format, 8)
	case bytes.HasPrefix(line, []byte("TSS62 clock ")):
		d.numeric(line, 61, clock62Format, 8)
	case bytes.HasPrefix(line, []byte("TSS62 delivery ")):
		d.numeric(line, 62, delivery62Format, 6)
	case bytes.HasPrefix(line, []byte("TSS62 timer ")):
		d.numeric(line, 63, timer62Format, 5)
	case bytes.HasPrefix(line, []byte("TSS62 interface ")):
		d.numeric(line, 64, interface62Format, 6)
	case bytes.HasPrefix(line, []byte("TSS62 ipc ")):
		d.numeric(line, 65, ipc62Format, 7)
	case bytes.HasPrefix(line, []byte("TSS62 chooser ")):
		d.numeric(line, 66, chooser62Format, 3)
	case bytes.HasPrefix(line, []byte("TSS62 waits ")):
		d.numeric(line, 67, waits62Format, 6)
	case bytes.HasPrefix(line, []byte("TSS62 agent ")):
		d.numeric(line, 68, agent62Format, 6)
	case bytes.HasPrefix(line, []byte("TSS62 launch ")):
		d.numeric(line, 69, launch62Format, 7)
	case bytes.HasPrefix(line, []byte("TSS61 receiver ")):
		d.numeric(line, 55, receiver61Format, 5)
	case bytes.HasPrefix(line, []byte("TSS61 writer ")):
		d.numeric(line, 56, writer61Format, 4)
	case bytes.HasPrefix(line, []byte("TSS61 waits ")):
		d.numeric(line, 57, waits61Format, 5)
	case bytes.HasPrefix(line, []byte("TSS61 chain ")):
		d.numeric(line, 58, chain61Format, 8)
	case bytes.HasPrefix(line, []byte("TSS61 display ")):
		d.numeric(line, 59, display61Format, 8)
	case bytes.HasPrefix(line, []byte("TSS60 renderer ")):
		d.numeric(line, 50, renderer60Format, 7)
	case bytes.HasPrefix(line, []byte("TSS60 chooser ")):
		d.numeric(line, 51, chooser60Format, 8)
	case bytes.HasPrefix(line, []byte("TSS60 syslog ")):
		d.numeric(line, 52, syslog60Format, 6)
	case bytes.HasPrefix(line, []byte("TSS60 dispatch ")):
		d.numeric(line, 53, dispatch60Format, 6)
	case bytes.HasPrefix(line, []byte("TSS60 interval ")):
		d.numeric(line, 54, interval60Format, 7)
	case bytes.HasPrefix(line, []byte("TSS59 scheduler ")):
		d.numeric(line, 46, scheduler59Format, 6)
	case bytes.HasPrefix(line, []byte("TSS59 logging ")):
		counters, ok := d.numeric(line, 47, logging59Format, 7)
		if ok {
			d.logging59 = counters
		}
	case bytes.HasPrefix(line, []byte("TSS59 agent ")):
		counters, ok := d.numeric(line, 48, agent59Format, 8)
		if ok {
			d.agent59 = counters
		}
	case bytes.HasPrefix(line, []byte("TSS59 carrier ")):
		counters, ok := d.numeric(line, 49, carrier59Format, 8)
		if ok {
			d.carrier59 = counters
		}
	case bytes.HasPrefix(line, []byte("TSS58 pressure ")):
		counters, ok := d.numeric(line, 39, pressure58Format, 8)
		if ok {
			d.pressure58 = counters
		}
	case bytes.HasPrefix(line, []byte("TSS58 syslog ")):
		d.numeric(line, 40, syslog58Format, 7)
	case bytes.HasPrefix(line, []byte("TSS58 dispatch ")):
		d.numeric(line, 41, dispatch58Format, 7)
	case bytes.HasPrefix(line, []byte("TSS58 lifecycle ")):
		counters, ok := d.numeric(line, 42, lifecycle58Format, 6)
		if ok {
			d.lifecycle58 = counters
		}
	case bytes.HasPrefix(line, []byte("TSS58 rootio ")):
		d.numeric(line, 43, rootio58Format, 8)
	case bytes.HasPrefix(line, []byte("TSS58 graphics ")):
		d.numeric(line, 44, graphics58Format, 6)
	case bytes.HasPrefix(line, []byte("TSS58 preview ")):
		d.numeric(line, 45, preview58Format, 7)
	case bytes.HasPrefix(line, []byte("TSS57 schedule ")):
		counters, ok := d.numeric(line, 32, schedule57Format, 8)
		if ok {
			d.schedule57 = counters
		}
	case bytes.HasPrefix(line, []byte("TSS57 timers ")):
		d.numeric(line, 33, timers57Format, 8)
	case bytes.HasPrefix(line, []byte("TSS57 interrupt ")):
		d.numeric(line, 34, interrupt57Format, 8)
	case bytes.HasPrefix(line, []byte("TSS57 keychain ")):
		counters, ok := d.numeric(line, 35, keychain57Format, 8)
		if ok {
			d.keychain57 = counters
		}
	case bytes.HasPrefix(line, []byte("TSS57 logger ")):
		counters, ok := d.numeric(line, 36, logger57Format, 3)
		if ok {
			d.logger57 = counters
		}
	case bytes.HasPrefix(line, []byte("TSS57 pacing ")):
		d.numeric(line, 37, pacing57Format, 8)
	case bytes.HasPrefix(line, []byte("TSS57 preview ")):
		d.numeric(line, 38, preview57Format, 7)
	case bytes.HasPrefix(line, []byte("TSS56 socket ")):
		counters, ok := d.numeric(line, 27, socket56Format, 8)
		if ok {
			d.socket56 = counters
		}
	case bytes.HasPrefix(line, []byte("TSS56 security ")):
		counters, ok := d.numeric(line, 28, security56Format, 7)
		if ok {
			d.security56 = counters
		}
	case bytes.HasPrefix(line, []byte("TSS56 interface ")):
		d.numeric(line, 29, interface56Format, 7)
	case bytes.HasPrefix(line, []byte("TSS56 dependencies ")):
		d.numeric(line, 30, dependencies56Format, 6)
	case bytes.HasPrefix(line, []byte("TSS56 config ")):
		d.numeric(line, 31, config56Format, 4)
	case bytes.HasPrefix(line, []byte("TSS55 net_services ")):
		d.numeric(line, 21, netServicesFormat, 4)
	case bytes.HasPrefix(line, []byte("TSS55 IPC ")):
		counters, ok := d.numeric(line, 22, ipcFormat, 8)
		if ok {
			d.ipc = counters
		}
	case bytes.HasPrefix(line, []byte("TSS55 sessions ")):
		counters, ok := d.numeric(line, 23, sessionsFormat, 8)
		if ok {
			d.sessions = counters
		}
	case bytes.HasPrefix(line, []byte("TSS55 lifecycle ")):
		d.numeric(line, 24, lifecycleFormat, 7)
	case bytes.HasPrefix(line, []byte("TSS55 NIC ")):
		counters, ok := d.numeric(line, 25, nicFormat, 8)
		if ok {
			d.nic = counters
		}
	case bytes.HasPrefix(line, []byte("TSS55 rings ")):
		counters, ok := d.numeric(line, 26, ringsFormat, 6)
		if ok {
			d.rings = counters
		}
	case bytes.HasPrefix(line, []byte("TSS54 WindowServer ")):
		counters, ok := d.numeric(line, 19, windowLaunchFormat, 6)
		if ok {
			d.windowRequests = counters[0]
			d.launchErrors = counters[2]
			d.pidMatches = counters[3]
			d.proxyExits = counters[4]
		}
	case bytes.HasPrefix(line, []byte("TSS54 Recovery ")):
		d.numeric(line, 20, recoveryLaunchFormat, 8)
	case bytes.HasPrefix(line, []byte("WindowServer startup ")):
		counters, ok := d.numeric(line, 18, launchFormat, 7)
		if ok {
			d.proxy = counters[0]
			d.exec = counters[1]
			d.execErrors = counters[2]
		}
	case bytes.HasPrefix(line, []byte("PVG mapping ")):
		_, err := fmt.Sscanf(string(line), pvgMappingFormat, &values[0], &values[1], &values[2], &values[3], &values[4], &values[5], &values[6], &x)
		if err == nil {
			d.snapshots[7] = fmt.Sprintf(pvgMappingFormat, values[0], values[1], values[2], values[3], values[4], values[5], values[6], x)
		}
	case bytes.HasPrefix(line, []byte("PVG events ")):
		_, err := fmt.Sscanf(string(line), pvgEventsFormat, &values[0], &values[1], &values[2], &values[3])
		if err == nil {
			d.snapshots[8] = fmt.Sprintf(pvgEventsFormat, values[0], values[1], values[2], values[3])
		}
	case bytes.HasPrefix(line, []byte("WindowServer diagnosis ")):
		_, err := fmt.Sscanf(string(line), windowDiagnosisFormat, &values[0], &values[1], &values[2])
		if err == nil {
			d.snapshots[9] = fmt.Sprintf(windowDiagnosisFormat, values[0], values[1], values[2])
		}
	case bytes.HasPrefix(line, []byte("TCP split ")):
		_, err := fmt.Sscanf(string(line), splitFormat, &values[0], &values[1], &values[2], &values[3])
		if err == nil {
			d.snapshots[10] = fmt.Sprintf(splitFormat, values[0], values[1], values[2], values[3])
			d.splitSeen = true
			d.syn = values[0]
			d.established = values[1]
			d.connected = values[2]
		}
	case bytes.HasPrefix(line, []byte("TCP relay ")):
		_, err := fmt.Sscanf(string(line), relayFormat, &values[0], &values[1], &values[2], &values[3], &values[4])
		if err == nil {
			d.snapshots[11] = fmt.Sprintf(relayFormat, values[0], values[1], values[2], values[3], values[4])
			d.helloFlows = values[3]
			d.replyFlows = values[4]
		}
	case bytes.HasPrefix(line, []byte("TCP assist ")):
		_, err := fmt.Sscanf(string(line), tcpAssistFormat, &x, &values[1], &values[2], &values[3], &values[4], &values[5], &values[6], &values[7])
		if err == nil {
			d.snapshots[0] = fmt.Sprintf(tcpAssistFormat, x, values[1], values[2], values[3], values[4], values[5], values[6], values[7])
		}
	case bytes.HasPrefix(line, []byte("Vulkan probe ")):
		_, err := fmt.Sscanf(string(line), vulkanProbeFormat, &x)
		if err == nil {
			d.snapshots[1] = fmt.Sprintf(vulkanProbeFormat, x)
		}
	case bytes.HasPrefix(line, []byte("PVG FIFO ")):
		_, err := fmt.Sscanf(string(line), pvgFIFOFormat, &values[0], &values[1], &values[2], &values[3], &values[4], &values[5], &values[6], &values[7], &values[8])
		if err == nil {
			d.snapshots[2] = fmt.Sprintf(pvgFIFOFormat, values[0], values[1], values[2], values[3], values[4], values[5], values[6], values[7], values[8])
		}
	case bytes.HasPrefix(line, []byte("PVG mapper ")):
		_, err := fmt.Sscanf(string(line), pvgMapperFormat, &values[0], &values[1], &values[2], &values[3])
		if err == nil {
			d.snapshots[3] = fmt.Sprintf(pvgMapperFormat, values[0], values[1], values[2], values[3])
		}
	case bytes.HasPrefix(line, []byte("WindowServer trace ")):
		_, err := fmt.Sscanf(string(line), windowServerTraceFormat, &values[0], &values[1], &values[2], &values[3])
		if err == nil {
			d.snapshots[4] = fmt.Sprintf(windowServerTraceFormat, values[0], values[1], values[2], values[3])
		}
	case bytes.HasPrefix(line, []byte("UCRT DNS ")):
		_, err := fmt.Sscanf(string(line), ucrtDNSFormat, &values[0], &values[1], &values[2])
		if err == nil {
			d.snapshots[5] = fmt.Sprintf(ucrtDNSFormat, values[0], values[1], values[2])
		}
	case bytes.HasPrefix(line, []byte("provisioning calls ")):
		_, err := fmt.Sscanf(string(line), provisioningCallsFormat, &values[0], &values[1], &values[2], &values[3])
		if err == nil {
			d.snapshots[6] = fmt.Sprintf(provisioningCallsFormat, values[0], values[1], values[2], values[3])
		}
	case bytes.HasPrefix(line, []byte("UCRT endpoint ")):
		_, err := fmt.Sscanf(string(line), "UCRT endpoint dns_questions=%d tls_name_hints=%d", &a, &b)
		if err == nil {
			d.endpoint = true
			d.questions = a
			d.nameHints = b
		}
	case bytes.HasPrefix(line, []byte("TCP probes ")):
		_, err := fmt.Sscanf(string(line), "TCP probes minimal_syn=%d client_hello=%d server_hello=%d alert=%d", &a, &b, &c, &e)
		if err == nil {
			d.probes = true
			d.minimal = a
			d.clientHello = b
			d.serverHello = c
			d.alerts = e
		}
	case bytes.HasPrefix(line, []byte("WindowServer events ")):
		_, err := fmt.Sscanf(string(line), "WindowServer events pthread_kill=%d kill=%d terminate=%d payload=%d reaped_abrt=%d", &a, &b, &c, &e, &f)
		if err == nil {
			d.termination = true
			d.pthread = a
			d.kill = b
			d.terminate = c
			d.payload = e
			d.abrt = f
		}
	case bytes.HasPrefix(line, []byte("PVG drains=")):
		_, err := fmt.Sscanf(string(line), "PVG drains=%d gfx_irq=%d iosfc_irq=%d painted=%d failed=%d", &a, &b, &c, &e, &f)
		if err == nil {
			d.render = true
			d.drains = a
			d.gfxIRQ = b
			d.surfaceIRQ = c
			d.painted = e
			d.failed = f
		}
	case bytes.HasPrefix(line, []byte("TCP pending ")):
		_, err := fmt.Sscanf(string(line), "TCP pending repeat_after_reply=%d guest_rst=%d wrong_ack=%d first_reply_ge_1s=%d", &a, &b, &c, &e)
		if err == nil {
			d.pending = true
			d.repeats = a
			d.resets = b
			d.wrong = c
			d.slow = e
		}
	case bytes.HasPrefix(line, []byte("guest SO_ERROR ")):
		_, err := fmt.Sscanf(string(line), "guest SO_ERROR clear=%d timeout=%d refused=%d reset=%d other=%d", &a, &b, &c, &e, &f)
		if err == nil {
			d.socket = true
			d.clear = a
			d.timeout = b
			d.refused = c
			d.reset = e
			d.other = f
		}
	case bytes.HasPrefix(line, []byte("guest lifecycle ")):
		_, err := fmt.Sscanf(string(line), "guest lifecycle window_reaped=%d window_signaled=%d reboot_requests=%d", &a, &b, &c)
		if err == nil {
			d.lifecycle = true
			d.reaped = a
			d.signaled = b
			d.reboots = c
		}
	case bytes.HasPrefix(line, []byte("PVG requested=")):
		_, err := fmt.Sscanf(string(line), "PVG requested=%d negotiated=%d fifo_requested=%t iosurface_ring=%t efi_writes=%d", &a, &b, &x, &y, &c)
		if err == nil {
			d.pvg = true
			d.requested = a
			d.negotiated = b
			d.fifo = x
			d.ring = y
			d.efi = c
		}
	case bytes.HasPrefix(line, []byte("framebuffer summary ")):
		var backend string

		painted := bytes.Contains(line, []byte(" pvg_painted="))
		field := "pvg_channels"

		if painted {
			field = "pvg_painted"
		}

		_, err := fmt.Sscanf(string(line), "framebuffer summary pngs=%d gfx_accesses=%d iosurface_accesses=%d display_backend=%s "+field+"=%d", &a, &b, &c, &backend, &e)
		if err == nil {
			switch backend {
			case "PVG", "EFI", "PE_Video", "boot_args", "unavailable":
				d.frame = true
				d.backend = backend
				d.pngs = a
				d.channels = e
				d.hasPainted = painted
			}
		}
	case bytes.HasPrefix(line, []byte("guest powered off, both disks flushed")):
		d.guestOff = true
		d.flushed = true
	case bytes.HasPrefix(line, []byte("host stopped VP")):
		d.hostStop = true
		d.flushed = bytes.Contains(line, []byte("both disks flushed"))
	}
}

// These observations have different scopes. An upstream socket may be for
// any public HTTPS service. Only a cleartext name on that same stream
// identifies the certificate endpoint. Neither proves issuance.
func (d guestDiagnostics) splitReport(w io.Writer) {
	if !d.splitSeen {
		return
	}

	stage := "no_public_https_syn"

	switch {
	case d.connected > 0:
		stage = "upstream_connected"
	case d.established > 0:
		stage = "guest_established"
	case d.syn > 0:
		stage = "waiting_for_guest_ack"
	}

	endpoint := "unseen"

	switch {
	case d.replyFlows > 0:
		endpoint = "reply_bytes"
	case d.helloFlows > 0:
		endpoint = "client_hello"
	case d.questions > 0:
		endpoint = "dns_only"
	}

	fmt.Fprintf(w, "VMApple | recovery transport https=%s tbsc=%s (traffic only, issuance unverified)\n", stage, endpoint)
}

func (d guestDiagnostics) report(w io.Writer) {
	d.splitReport(w)

	for _, snapshot := range d.snapshots {
		if snapshot != "" {
			fmt.Fprintln(w, "VMApple | "+snapshot)
		}
	}

	if d.trial != "" {
		fmt.Fprintln(w, d.trial)
	}

	if d.endpoint {
		fmt.Fprintf(w, "VMApple | UCRT endpoint dns_questions=%d tls_name_hints=%d (network hints only)\n", d.questions, d.nameHints)
	}

	if d.probes {
		fmt.Fprintf(w, "VMApple | TCP probes minimal_syn=%d client_hello=%d server_hello=%d alert=%d (record hints only)\n", d.minimal, d.clientHello, d.serverHello, d.alerts)
	}

	if d.termination {
		fmt.Fprintf(w, "VMApple | WindowServer events pthread_kill=%d kill=%d terminate=%d payload=%d reaped_abrt=%d\n", d.pthread, d.kill, d.terminate, d.payload, d.abrt)
	}

	if d.render {
		fmt.Fprintf(w, "VMApple | PVG drains=%d gfx_irq=%d iosfc_irq=%d painted=%d failed=%d\n", d.drains, d.gfxIRQ, d.surfaceIRQ, d.painted, d.failed)
	}

	if d.pending {
		fmt.Fprintf(w, "VMApple | TCP pending repeat_after_reply=%d guest_rst=%d wrong_ack=%d first_reply_ge_1s=%d\n", d.repeats, d.resets, d.wrong, d.slow)
	}

	if d.socket {
		fmt.Fprintf(w, "VMApple | guest SO_ERROR clear=%d timeout=%d refused=%d reset=%d other=%d (all sockets)\n", d.clear, d.timeout, d.refused, d.reset, d.other)
	}

	if d.lifecycle {
		fmt.Fprintf(w, "VMApple | guest lifecycle window_reaped=%d window_signaled=%d reboot_requests=%d\n", d.reaped, d.signaled, d.reboots)
	}

	if d.pvg {
		fmt.Fprintf(w, "VMApple | PVG requested=%d negotiated=%d fifo_requested=%t iosurface_ring=%t efi_writes=%d\n", d.requested, d.negotiated, d.fifo, d.ring, d.efi)
	}

	if d.frame && d.hasPainted {
		fmt.Fprintf(w, "VMApple | display backend=%s pngs=%d pvg_painted=%d (capture only)\n", d.backend, d.pngs, d.channels)
	} else if d.frame {
		fmt.Fprintf(w, "VMApple | display backend=%s pngs=%d pvg_channels=%d (capture only)\n", d.backend, d.pngs, d.channels)
	}

	if d.guestOff || d.hostStop {
		fmt.Fprintf(w, "VMApple | shutdown evidence guest_off=%t host_stop=%t flushed=%t\n", d.guestOff, d.hostStop, d.flushed)
	}
}

// Generated after the command's pipes have drained and the child has
// closed both images. Keep this file independent of the raw serial log.
func (opts Options) saveGuestReport(capture string, b *bootEvidence, t *provisioningTrace) error {
	var buf bytes.Buffer

	fmt.Fprintf(&buf, "VMApple | disk session disposable=%t recovery_probe=%t\n", opts.disposable(), opts.ProbeRecovery)
	b.report(opts.bootEvidence, &buf)

	if t != nil {
		t.summary(&buf)
	}

	s := opts.session
	if s != nil {
		if s.checked && s.err == nil {
			same := s.before.bank.volume == s.after.bank.volume
			fmt.Fprintf(&buf, "VMApple | policy transition normal_before=%t normal_after=%t paired_after=%t same_volume=%t\n", s.before.normalFile, s.after.normalFile, s.after.pairFiles, same)
			fmt.Fprintf(&buf, "VMApple | policy trial_ready=%t (metadata only)\n", s.verifyReady() == nil)
		} else {
			fmt.Fprintln(&buf, "VMApple | policy transition unavailable")
		}
	}

	f, err := os.OpenFile(filepath.Join(capture, "provisioning.txt"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}

	_, err = buf.WriteTo(f)
	closeErr := f.Close()

	if err != nil {
		return err
	}

	return closeErr
}
