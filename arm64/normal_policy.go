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
	pending                           []byte
	oversized                         bool
	reads                             bootReads
	network                           bootNetwork
	launchd, recovery, desktop        bool
	activation, policyTool, installer bool
}

// Retain only aggregate packet evidence from the last boot. These counters
// cannot establish a TLS handshake or identify the activation endpoint.
type bootNetwork struct {
	seen, lease, dns, ntp, tx443, rx443 bool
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
	if len(line) > 512 || !bytes.HasPrefix(line, []byte("VMApple | IPv4 DHCP_offer/ack=")) {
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
		b.launchd = false
		b.recovery = false
		b.desktop = false
		b.activation = false
		b.policyTool = false
		b.installer = false
	}

	v, ok := bytes.CutPrefix(line, []byte("VMApple | boot process hint="))
	if ok {
		name, _, _ := strings.Cut(string(v), " instructions=")

		switch name {
		case "launchd":
			b.launchd = true
		case "recoveryosd", "RecoveryOSLauncher", "Recovery Assistant Service", "Recovery", "RecoveryOS", "Recovery Assistant", "RecoveryUIService", "macOS Recovery", "macOS Utilities":
			b.recovery = true
		case "mobileactivationd", "activationd", "activationfired", "Activate Mac", "Mac Activation", "MobileActivation":
			b.activation = true
		case "bootpolicyd", "bputil", "bless":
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

	return installed && b.desktop
}
