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
	pending                    []byte
	oversized                  bool
	reads                      bootReads
	launchd, recovery, desktop bool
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

func (b *bootEvidence) observe(line []byte) {
	b.reads.observe(line)

	if bytes.HasPrefix(line, []byte("VMApple | boot attempt=")) {
		b.launchd = false
		b.recovery = false
		b.desktop = false
	}

	v, ok := bytes.CutPrefix(line, []byte("VMApple | boot process hint="))
	if ok {
		name, _, _ := strings.Cut(string(v), " instructions=")

		switch name {
		case "launchd":
			b.launchd = true
		case "recoveryosd", "Recovery", "RecoveryOS", "Recovery Assistant", "RecoveryUIService", "macOS Recovery", "macOS Utilities":
			b.recovery = true
		case "loginwindow", "Setup Assistant", "Finder", "Dock":
			b.desktop = true
		}
	}
}

func (b *bootEvidence) report(payloads []bootExtents, w io.Writer) bool {
	source := b.reads.match(payloads)
	installed := source == "main/Preboot" && b.launchd && !b.recovery

	fmt.Fprintf(w, "VMApple | boot evidence source=%s launchd=%t recovery_hint=%t login_or_setup_hint=%t installed_userspace=%t (activity hints only)\n", source, b.launchd, b.recovery, b.desktop, installed)

	return installed && b.desktop
}
