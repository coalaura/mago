package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/coalaura/mago/internal/ui"
)

type recoveryProgress struct {
	lastMarker   time.Time
	exited       time.Time
	reason       string
	failure      error
	warned       bool
	reportedExit bool
}

var (
	// A successful shell exit does not prove that the provisioning script ran.
	// Ignore unrelated launchd traffic and duplicate bootstrap attempts.
	recoveryExit = regexp.MustCompile(`(?m)\(system/local\.mago\.recovery(?: \[[0-9]+\])?\) [^:\r\n]*: exited due to (exit\([0-9]+\)|signal:? [[:alnum:] _().-]{1,60})`)

	// Include the archive reader's byte counts without echoing raw guest output.
	truncatedTar = regexp.MustCompile(`Truncated input file \(needed [0-9]+ bytes, only [0-9]+ available\)`)
)

func (session *monitor) checkRecovery(now time.Time) error {
	state := &session.recovery
	if state.failure != nil {
		if !state.warned && now.Sub(state.lastMarker) >= 90*time.Second {
			state.warned = true
			ui.Log.Warnln(fmt.Sprintf("%v. Still waiting for power off. Check %s", state.failure, session.vm.work))
		}

		return nil
	}

	if session.receipt.nonce == "" || session.vm.state.Handoff || strings.Contains(session.seen, "|CONFIGURED|") {
		return nil
	}

	if !state.exited.IsZero() && now.Sub(state.exited) >= 3*time.Second && !state.reportedExit {
		state.reportedExit = true

		if session.seen == "" && session.untouchedTarget() {
			return fmt.Errorf("the Recovery job ended (%s) before its first startup marker. Stopping the untouched Recovery boot without advancing the checkpoint", state.reason)
		}

		// A missing log line must never cause power loss on an installed,
		// formatted or otherwise ambiguous disk.
		session.stage = "Recovery job exited before a confirmed handoff"

		ui.Log.Warnln(fmt.Sprintf("%s (%s). Keeping the VM running. Check %s", session.stage, state.reason, session.vm.work))

		return nil
	}

	if state.warned || state.reportedExit {
		return nil
	}

	since := state.lastMarker
	limit := 5 * time.Minute

	if since.IsZero() {
		since = session.began
		limit = 90 * time.Second
	}

	if now.Sub(since) >= limit {
		state.warned = true
		if state.lastMarker.IsZero() {
			session.stage = "Waiting for the Recovery startup job"
		}

		ui.Log.Warnln(fmt.Sprintf("No new Recovery milestone for %s. The VM is still running. Check %s", now.Sub(since).Round(time.Second), filepath.Join(session.vm.work, "serial.log")))
	}

	return nil
}

// Only stop a failed first boot if both independent on-disk checks agree.
// Any read error, evidence of provisioning, or changed GPT leaves the VM on.
func (session *monitor) untouchedTarget() bool {
	vm := session.vm
	if session.phase != "recovery" || vm.state.Phase != "recovery" || vm.action != "create" || vm.state.Resets != 0 || vm.state.Volume != "" || vm.state.Handoff || !validID(vm.state.Guard) || session.receipt.offset < partitionStart {
		return false
	}

	tools, err := os.Open(filepath.Join(vm.work, "tools.img"))
	if err != nil {
		return false
	}

	defer tools.Close()

	data, err := readAt(tools, session.receipt.offset, 512)
	if err != nil || !bytes.Equal(data, make([]byte, 512)) {
		return false
	}

	disk, err := os.Open(vm.diskPath)
	if err != nil {
		return false
	}

	defer disk.Close()

	store, err := storeID(disk, vm.state.Guard)
	return err == nil && store == ""
}

func recoveryFailure(tag string, raw []byte) error {
	if tag == "FAILEDEXTRACTING" {
		reason := truncatedTar.Find(raw)
		if reason != nil {
			return fmt.Errorf("could not extract APP.TAR in Recovery (%s) %s", tag, reason)
		}

		return fmt.Errorf("could not extract APP.TAR in Recovery (%s)", tag)
	}

	return fmt.Errorf("the Recovery job failed at %s", strings.TrimPrefix(tag, "FAILED"))
}
