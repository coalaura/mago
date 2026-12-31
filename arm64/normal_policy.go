package arm64

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/coalaura/mago/internal/ui"
)

const normalPolicyNonce = "Ap,LocalPolicyNonceHash"

// Correlate one boot attempt's actual disk reads with its userspace.
// WindowServer alone runs in both environments.
type bootEvidence struct {
	reims                                   string
	pending                                 []byte
	oversized                               bool
	reads                                   bootReads
	network                                 bootNetwork
	windowSpaces, windowExits, windowAborts uint64
	windowSummary                           bool
	diagnostics                             guestDiagnostics
	launchd, recovery, desktop              bool
	activation, policyTool, installer       bool
}

// Retain only aggregate packet evidence from the last boot. These counters
// cannot establish a TLS handshake or identify the activation endpoint.
type bootNetwork struct {
	seen, lease, dns, ntp, tx443, rx443                                                             bool
	tcp, payload, path                                                                              bool
	mode                                                                                            string
	guestChecksum                                                                                   bool
	unscaled, hints, badTX, zeroWindow                                                              uint64
	matched, completed, txBytes, rxBytes, tx443Bytes, rx443Bytes, readbackBad, dma, invalid, badMAC uint64
}

// Experimental. restored owns policy creation and persistence. Only relay
// an explicit normal-policy binding, never infer it from recovery or NVRAM.
func (session *restoreSession) normalPolicy(args dict) (dict, error) {
	if !session.experimentalPolicy || len(args) != 3 {
		return nil, errors.New("unsupported RestoreLocalPolicy schema, expected exactly a volume UUID, next-stage hash and local nonce hash")
	}

	request, payload, err := session.boundPolicyRequest(args, normalPolicyNonce)
	if err != nil {
		return nil, err
	}

	keys := []string{"Ap,VolumeUUID", "Ap,NextStageIM4MHash", normalPolicyNonce}

	for _, key := range keys {
		if len(bytes.Trim(request[key].([]byte), "\x00")) == 0 {
			return nil, fmt.Errorf("empty RestoreLocalPolicy binding %s", key)
		}
	}

	ticket, err := requestTicket(session.ctx, session.signing, request)
	if err != nil {
		return nil, fmt.Errorf("normal policy signing: %w", err)
	}

	summary, ok := ticketIdentity(ticket, session.ecid)
	if !ok {
		return nil, fmt.Errorf("normal policy ticket identity: %s", summary)
	}

	policy, err := image4(payload, ticket)
	if err != nil {
		return nil, err
	}

	session.normalReplies++

	ui.Debug("VMApple | RestoreLocalPolicy signed reply prepared bytes=%d identity_match=true (guest validation pending)", len(policy))

	return dict{"Ap,LocalPolicy": policy}, nil
}

func (b *bootEvidence) Write(p []byte) (int, error) {
	size := len(p)

	for len(p) > 0 {
		line, tail, ok := bytes.Cut(p, []byte{'\n'})

		b.oversized = b.oversized || len(b.pending)+len(line) > 512
		if !b.oversized {
			b.pending = append(b.pending, line...)
		}

		if !ok {
			break
		}

		if !b.oversized {
			b.observe(bytes.TrimSpace(b.pending))
		}

		b.pending = b.pending[:0]
		b.oversized = false
		p = tail
	}

	return size, nil
}

func (n *bootNetwork) observe(line []byte) {
	if len(line) > 512 || !bytes.HasPrefix(line, []byte("VMApple | ")) {
		return
	}

	// Parse snapshots, never sum cumulative counters. Commit a snapshot
	// only after parsing all fields needed for that measurement.
	var (
		a    uint64
		b    uint64
		c    uint64
		skip uint64
	)

	switch {
	case bytes.HasPrefix(line, []byte("VMApple | TCPv4 SYN_coalesced=")):
		_, err := fmt.Sscanf(string(line), "VMApple | TCPv4 SYN_coalesced=%d SYNACK_matched=%d SYNACK_unmatched=%d handshake_ACK=%d data_valid_rx=%d", &skip, &a, &skip, &b, &skip)
		if err == nil {
			n.tcp = true
			n.matched = a
			n.completed = b
		}

		return
	case bytes.HasPrefix(line, []byte("VMApple | TCPv4 ACK_tx/rx=")):
		_, err := fmt.Sscanf(string(line), "VMApple | TCPv4 ACK_tx/rx=%d/%d payload_bytes_tx/rx=%d/%d", &skip, &skip, &a, &b)
		if err == nil {
			n.payload = true
			n.txBytes = a
			n.rxBytes = b
		}

		return
	case bytes.HasPrefix(line, []byte("VMApple | VirtIO RX SYNACK_dma=")):
		_, err := fmt.Sscanf(string(line), "VMApple | VirtIO RX SYNACK_dma=%d head_reused=%d invalid=%d mac_mismatch=%d", &a, &skip, &b, &c)
		if err == nil {
			n.dma = a
			n.invalid = b
			n.badMAC = c
		}

		return
	case bytes.HasPrefix(line, []byte("VMApple | TCP path mode=")):
		var (
			mode       string
			negotiated bool
			unscaled   uint64
			hints      uint64
			badTX      uint64
			zero       uint64
		)

		_, err := fmt.Sscanf(string(line), "VMApple | TCP path mode=%s guest_csum=%t unscaled_syn=%d SYNACK_hints=%d readback_bad=%d zero_window=%d invalid_tx=%d tcp443_payload_tx/rx=%d/%d", &mode, &negotiated, &unscaled, &hints, &a, &zero, &badTX, &b, &c)
		if err == nil && (mode == "Compat" || mode == "Standard" || mode == "Software" || mode == "Wire" || mode == "Minimal" || mode == "Offload" || mode == "Split") {
			n.mode = mode
			n.guestChecksum = negotiated
			n.unscaled = unscaled
			n.hints = hints
			n.badTX = badTX
			n.zeroWindow = zero
			n.path = true
			n.readbackBad = a
			n.tx443Bytes = b
			n.rx443Bytes = c
		}

		return
	}

	if !bytes.HasPrefix(line, []byte("VMApple | IPv4 DHCP_offer/ack=")) {
		return
	}

	var (
		ignore  uint64
		ack     uint64
		answers uint64
		ntpRx   uint64
		tx443   uint64
		rx443   uint64
	)

	_, err := fmt.Sscanf(string(line), "VMApple | IPv4 DHCP_offer/ack=%d/%d DNS_answer/empty/nxdomain/error=%d/%d/%d/%d NTP_tx/rx=%d/%d TCP_syn/synack/rst_rx=%d/%d/%d TCP443_tx/rx=%d/%d",
		&ignore, &ack, &answers, &ignore, &ignore, &ignore, &ignore, &ntpRx, &ignore, &ignore, &ignore, &tx443, &rx443)

	if err != nil {
		return
	}

	n.seen = true
	n.lease = n.lease || ack > 0
	n.dns = n.dns || answers > 0
	n.ntp = n.ntp || ntpRx > 0
	n.tx443 = n.tx443 || tx443 > 0
	n.rx443 = n.rx443 || rx443 > 0
}

func (b *bootEvidence) observe(line []byte) {
	b.reads.observe(line)
	b.network.observe(line)

	if bytes.HasPrefix(line, []byte("VMApple | boot attempt=")) {
		b.network = bootNetwork{}
		b.diagnostics = guestDiagnostics{}
		b.windowSpaces = 0
		b.windowExits = 0
		b.windowAborts = 0
		b.windowSummary = false
		b.launchd = false
		b.recovery = false
		b.desktop = false
		b.activation = false
		b.policyTool = false
		b.installer = false
	}

	b.diagnostics.observe(line)

	if len(line) <= 512 && bytes.HasPrefix(line, []byte("VMApple | EL0 entry space=")) && bytes.Contains(line, []byte(" startup_hint=WindowServer instructions=")) && !b.windowSummary {
		b.windowSpaces++
	}

	if len(line) <= 512 && bytes.HasPrefix(line, []byte("VMApple | WindowServer spaces=")) {
		var (
			spaces uint64
			exits  uint64
			aborts uint64
		)

		_, err := fmt.Sscanf(string(line), "VMApple | WindowServer spaces=%d exit_requests=%d abort_requests=%d", &spaces, &exits, &aborts)
		if err == nil {
			b.windowSpaces = spaces
			b.windowExits = exits
			b.windowAborts = aborts
			b.windowSummary = true
		}
	}

	v, ok := bytes.CutPrefix(line, []byte("VMApple | boot process hint="))
	if ok {
		name, _, _ := strings.Cut(string(v), " instructions=")

		switch name {
		case "launchd":
			b.launchd = true
		case "recoveryosd", "RecoveryOSLauncher", "Recovery Assistant Service", "Recovery", "RecoveryOS", "Recovery Assistant", "RecoveryUIService", "macOS Recovery", "macOS Utilities":
			b.recovery = true
		case "ActivationUI", "mobileactivationd", "activationd", "activationfired", "Activate Mac", "Mac Activation", "MobileActivation":
			b.activation = true
		case "bootpolicyhelper", "bootpolicyd", "bputil", "bless":
			b.policyTool = true
		case "OSInstaller", "InstallAssistant", "OSInstallerSetup", "Install macOS", "RecoveryOSInstaller":
			b.installer = true
		case "loginwindow", "Setup Assistant", "Finder", "Dock":
			b.desktop = true
		}
	}
}

func (b *bootEvidence) report(payloads []bootExtents, w io.Writer) bool {
	source := b.reads.match(payloads)
	installed := source == "main/Preboot" && b.launchd && !b.recovery

	fmt.Fprintf(w, "VMApple | boot evidence source=%s launchd=%t recovery_hint=%t login_or_setup_hint=%t installed_userspace=%t (activity hints only)\n", source, b.launchd, b.recovery, b.desktop, installed)

	fmt.Fprintf(w, "VMApple | provisioning process hints activation=%t policy_tool=%t installer=%t (execution hints, not issuance)\n", b.activation, b.policyTool, b.installer)

	n := b.network
	if n.seen {
		fmt.Fprintf(w, "VMApple | boot IPv4 dhcp_ack=%t dns_answer=%t ntp_rx=%t tcp443_tx=%t tcp443_rx=%t (packet activity only)\n", n.lease, n.dns, n.ntp, n.tx443, n.rx443)
	}

	if n.tcp {
		stage := "no_matched_reply"

		switch {
		case n.readbackBad != 0 || n.invalid != 0 || n.badMAC != 0:
			stage = "rx_anomaly"
		case n.completed != 0:
			stage = "handshake_observed"
		case n.matched != 0:
			stage = "reply_without_observed_ack"
		}

		fmt.Fprintf(w, "VMApple | TCP evidence stage=%s matched=%d dma=%d handshake_ACK=%d\n", stage, n.matched, n.dma, n.completed)
	}

	if n.payload {
		fmt.Fprintf(w, "VMApple | TCP payload bytes tx=%d rx=%d\n", n.txBytes, n.rxBytes)
	}

	if n.path {
		fmt.Fprintf(w, "VMApple | TCP mode=%s guest_csum=%t unscaled_syn=%d SYNACK_hints=%d zero_window=%d invalid_tx=%d\n", n.mode, n.guestChecksum, n.unscaled, n.hints, n.zeroWindow, n.badTX)
		fmt.Fprintf(w, "VMApple | TCP readback_bad=%d port443_bytes_tx/rx=%d/%d (aggregate, TLS and activation unverified)\n", n.readbackBad, n.tx443Bytes, n.rx443Bytes)
	}

	if b.windowSummary {
		fmt.Fprintf(w, "VMApple | display evidence WindowServer_spaces=%d exit_requests=%d abort_requests=%d\n", b.windowSpaces, b.windowExits, b.windowAborts)
	} else if b.windowSpaces > 0 {
		fmt.Fprintf(w, "VMApple | display evidence WindowServer_spaces=%d (entry hints only)\n", b.windowSpaces)
	}

	fmt.Fprint(w, b.reims)
	b.checkpoints(w)
	b.diagnostics.report(w)

	return installed && b.desktop
}
