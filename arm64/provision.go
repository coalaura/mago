package arm64

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// These are aggregate PurpleReverseProxy counters, not HTTP outcomes.
type certificateRelay struct {
	ucrt, dcrt relayActivity
}

type relayActivity struct {
	seen, traffic, connected, failed bool
}

type provisionState struct {
	bootGroup
	bank      bankInfo
	slotReady bool
}

func (r *certificateRelay) observe(line []byte) {
	_, fields, ok := bytes.Cut(line, []byte("VMApple | certificate relay phase=create_production_"))
	if !ok || len(fields) > 512 {
		return
	}

	stage, counters, ok := bytes.Cut(fields, []byte(" "))
	if !ok {
		return
	}

	var activity *relayActivity

	switch string(stage) {
	case "ucrt":
		activity = &r.ucrt
	case "dcrt":
		activity = &r.dcrt
	default:
		return
	}

	var (
		dials       uint64
		opened      uint64
		refused     uint64
		dialErr     uint64
		protocolErr uint64
		tx          uint64
		rx          uint64
	)

	_, err := fmt.Sscanf(string(counters), "new_dials=%d connected=%d refused=%d dial_errors=%d protocol_errors=%d guest_to_host=%d host_to_guest=%d", &dials, &opened, &refused, &dialErr, &protocolErr, &tx, &rx)
	if err != nil {
		return
	}

	activity.seen = true
	activity.traffic = activity.traffic || tx != 0 || rx != 0
	activity.connected = activity.connected || opened != 0 || dials != 0
	activity.failed = activity.failed || refused != 0 || dialErr != 0 || protocolErr != 0
}

func (a relayActivity) status() string {
	switch {
	case !a.seen:
		return "unknown"
	case a.failed:
		return "relay_error_seen"
	case a.traffic:
		return "traffic"
	case a.connected:
		return "dial_without_traffic"
	default:
		return "idle"
	}
}

func (r *certificateRelay) report(w io.Writer) {
	fmt.Fprintf(w, "Certificate checkpoint relay UCRT=%s DCRT=%s (all channels)\n", r.ucrt.status(), r.dcrt.status())
}

// Inspect only metadata. A policy filename is independent of the active
// Preboot directory name. Do not copy, decode or compare policy contents.
func (files *prebootFiles) policies(dirs iscDirectory, group string, recoveryGroups map[string]bool, state *bootGroup) {
	for name, id := range dirs[2] {
		if id == 0 || !uuidName.MatchString(name) {
			continue
		}

		policy := dirs[id]["LOCALPOLICY"]

		if name == group {
			state.iscGroup = true
			state.iscPolicyDir = policy != 0
		}

		if policy == 0 {
			continue
		}

		entries := dirs[policy]

		for leaf, inode := range entries {
			if files.inodes[inode].size == 0 {
				continue
			}

			stem, ok := strings.CutSuffix(leaf, ".RECOVERY.IMG4")
			if ok {
				if hashDirectory(stem) && name != group && recoveryGroups[name] {
					state.systemRecovery = true
				}

				continue
			}

			stem, ok = strings.CutSuffix(leaf, ".IMG4")
			if name == group && ok && hashDirectory(stem) {
				state.normalFile = true

				if files.inodes[entries[stem+".RECOVERY.IMG4"]].size > 0 {
					state.pairFiles = true
				}
			}
		}
	}
}

// Do not send raw inventory (UUIDs and paths) to the shareable report.
func inspectProvisioning(dir string, w io.Writer) (provisionState, error) {
	var state provisionState

	ecid, err := machineECID(dir)
	if err != nil || ecid == 0 {
		return state, errors.New("invalid local VM identity")
	}

	aux, err := readAux(dir, "aux.img")
	if err != nil {
		return state, err
	}

	defer clear(aux)

	slot, slotErr := readBootSlot(aux, ecid)
	if slotErr == nil {
		repair, nonceErr := slot.needsRepair()
		state.slotReady = nonceErr == nil && !repair
	}

	fmt.Fprintf(w, "AUX initial_slot_identity_match=%t boot_nonce_match=%t (pinned layout, ticket fields only)\n", slotErr == nil, state.slotReady)

	state.bank, err = currentCHRP(bankPair(aux), false)
	if err != nil {
		return state, fmt.Errorf("reading selected CHRP bank: %w", err)
	}

	group := volumeGroup(state.bank.volume)

	state.bootGroup, err = inspectBootGroup(dir, group, io.Discard)
	if err != nil {
		return state, err
	}

	fmt.Fprintf(w, "Startup group_matches=%t recovery_command=%t active_preboot_payload=%t system_recovery_payload=%t\n", state.matches(), state.bank.command != "", state.payload("main", "Preboot"), state.payload("recovery", "Recovery"))
	fmt.Fprintf(w, "iSC normal_entry=%t paired_entry=%t normal_nonempty=%t same_stem_nonempty_pair=%t system_recovery_nonempty=%t (metadata only)\n", state.normal, state.paired, state.normalFile, state.pairFiles, state.systemRecovery)

	state.reportReadiness(w)

	return state, nil
}

// Report eligibility to *attempt* provisioning independently of firmware
// acceptance. Missing files and unparsed stream sizes are both inconclusive.
func (s provisionState) reportReadiness(w io.Writer) {
	fmt.Fprint(w, "VMApple | active Preboot nonempty")

	for i, object := range prebootObjects {
		fmt.Fprintf(w, " %s=%t", object.label, s.objects[i])
	}

	fmt.Fprintln(w)
	stage := "no_group_directory"

	switch {
	case !s.matches():
		stage = "startup_group_mismatch"
	case s.normalFile && s.pairFiles:
		stage = "normal_and_paired"
	case s.normalFile:
		stage = "normal_only"
	case s.normal:
		stage = "normal_size_unconfirmed"
	case s.paired:
		stage = "paired_only"
	case s.iscPolicyDir:
		stage = "no_normal_entry"
	case s.iscGroup:
		stage = "no_policy_directory"
	}

	fmt.Fprintf(w, "VMApple | selected iSC stage=%s recovery_session_ready=%t normal_trial_candidate=%t (metadata only)\n", stage, s.ready(false) == nil, s.ready(true) == nil)
}

func (s provisionState) payload(partition, volume string) bool {
	for _, p := range s.payloads {
		if p.partition == partition && p.volume == volume && p.iBoot != 0 && p.kernel != 0 {
			return true
		}
	}

	return false
}

func (s provisionState) ready(resume bool) error {
	switch {
	case !s.slotReady || !s.matches() || !s.payload("main", "Preboot") || volumeGroup(s.bank.volume) == "":
		return errors.New("incomplete or inconsistent installed identity, boot slot or Preboot group")
	case resume && (!s.normal || !s.normalFile):
		return errors.New("no nonempty normal LocalPolicy for this group, leaving startup selection unchanged")
	case !resume && (s.normal || s.normalFile):
		return errors.New("normal policy entry already present, inspect its size and verify with --try-macos before --resume-macos")
	case !resume && (!s.systemRecovery || !s.payload("recovery", "Recovery")):
		return errors.New("system recovery payload or recovery policy unavailable")
	}

	return nil
}

type sessionInventory struct {
	before, after provisionState
	checked       bool
	err           error
}

func (s *sessionInventory) check(dir string, w io.Writer) {
	s.checked = true
	after, err := inspectProvisioning(dir, w)
	s.after = after
	s.err = err

	if err != nil {
		fmt.Fprintln(w, "VMApple | post-session policy inventory unavailable")

		return
	}

	fmt.Fprintf(w, "VMApple | policy transition normal_before=%t normal_after=%t paired_after=%t same_volume=%t\n", s.before.normalFile, s.after.normalFile, s.after.pairFiles, s.before.bank.volume == s.after.bank.volume)
}

func (s sessionInventory) verifyReady() error {
	if !s.checked {
		return errors.New("post-session inventory unavailable")
	}

	if s.err != nil {
		return s.err
	}

	if s.after.bank.volume != s.before.bank.volume {
		return errors.New("startup volume changed, inspect original and current group before continuing")
	}

	return s.after.ready(true)
}

// Keep the machine lock through both inventories and the guest session.
// The guest owns activation. Neither an HTTP success nor a recovery-only
// policy authorizes a persistent change to the startup selection.
func provisionSession(ctx context.Context, self, dir string, opts Options) error {
	before, err := inspectProvisioning(dir, os.Stderr)
	if err != nil {
		return err
	}

	err = before.ready(opts.ResumeMacOS)
	if err != nil {
		return err
	}

	rom, err := diskFirmware(ctx, dir, "installed")
	if err != nil {
		return err
	}

	opts.Firmware = rom
	if opts.ResumeMacOS {
		err = selectProvisionedMacOS(dir, before.bank, before.bootGroup)
		if err != nil {
			return err
		}
	} else {
		// Preserve the original bank and device data even if the guest
		// changes its boot choice. This backup is not a root disk snapshot.
		aux, err := readAux(dir, "aux.img")
		if err != nil {
			return err
		}

		file, err := os.Open(filepath.Join(dir, "aux.img"))
		if err != nil {
			return err
		}

		err = errors.Join(commitAux(file, aux, "aux-before-provision-*.img", nil), file.Close())
		clear(aux)

		if err != nil {
			return err
		}

		fmt.Fprintln(os.Stderr, "VMApple | persistent guest session, firmware chooses startup. Use Recovery activation if offered. Guest writes persist on both disks.")
	}

	opts.bootEvidence = before.payloads
	opts.session = &sessionInventory{before: before}
	bootErr := bootRestoredMachine(ctx, self, dir, opts, nil)

	if !opts.session.checked && bootErr != nil {
		return bootErr
	}

	err = opts.session.verifyReady()
	if err != nil {
		return errors.Join(bootErr, err)
	}

	if bootErr == nil && opts.VerifyProvisioning && ctx.Err() == nil {
		// A nonempty file is only a reason to try booting. Keep the
		// recovery command on disk until the user chooses --resume-macos.
		fmt.Fprintln(os.Stderr, "VMApple | testing new normal policy with a disposable startup trial")
		opts.session = nil
		opts.ProvisionSession = false
		opts.TryMacOS = true

		return bootRestoredMachine(ctx, self, dir, opts, nil)
	}

	if !opts.ResumeMacOS && bootErr == nil {
		fmt.Fprintln(os.Stderr, "VMApple | new normal policy file observed. Verify guest acceptance with --try-macos before --resume-macos.")
	}

	return bootErr
}
