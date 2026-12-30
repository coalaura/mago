package arm64

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
)

const (
	maxRestoreLogSize = 512 << 20
	proxyStallEvent   = "proxy_three_bytes_no_reply"
)

type restoreLogMarker struct {
	token, event string
}

type provisionLogSource struct {
	kind string
	path string
}

// Child stderr and the USB restore transport are independent streams. Match
// fixed markers without retaining complete logs or logging identity values.
type provisioningTrace struct {
	generator, creating, defaultMarker, missingUCRT, dcrtAttempt bool

	clock                                                      ucrtClock
	exchange                                                   ucrtExchange
	machine                                                    uint64
	ucrtHTTP                                                   int
	statusFromGuest                                            bool
	requests, responses                                        int
	latestOutcome, latestCheck                                 string
	issueStarted, ownerKey, pkaUnsupported, attestationMissing bool
	latestFailure, latestRetry, latestAppleError               bool
	nonceReset, normalWrite                                    bool
	pairedWrite, recoveryWrite                                 bool
	dcrtFailed                                                 bool
	warnings                                                   io.Writer
	pending                                                    []byte
	oversized                                                  bool
	unsupported, warnedUCRT, warnedSkip                        bool
	rejectedUCRT                                               bool
	continuedDCRT                                              atomic.Bool
}

// Compare both first extents against one candidate and one firmware attempt.
// A partition read alone cannot identify the boot volume.
type bootExtents struct {
	partition, volume string
	iBoot, kernel     uint64
}

type bootReads map[uint64]string

var restoreLogMarkers = [...]restoreLogMarker{
	{"avp_pka: unsupported host", "vpkeystore_pka_unsupported_host"},
	{"oik initialized", "owner_key_initialized"},
	{"(optional): RestoreAttestation", "optional_restore_attestation_missing"},
	{"Host does not support restore attestation", "restore_attestation_unavailable"},
	{"MobileActivationSoftwareUpdate: internal_build: false", "activation_release_build"},
	{"MobileActivationSoftwareUpdate: hardware_model: VMA2MACOSAP", "activation_vma2"},
	{"Issuing UCRT request", "UCRT_attempt"},
	{"Issuing DCRT request", "DCRT_attempt"},
	{"UCRT is missing.", "UCRT_missing"},
	{"entering ramrod_generate_default_local_policy", "normal_generator_entered"},
	{"BootPolicy: creating macOS local policy", "normal_policy_create"},
	{"BootPolicy: Local policy signing", "local_policy_signing"},
	{"Generated a valid default local policy", "default_policy_success_marker"},
	{"Remote Policy End: Success!", "remote_policy_end"},
	{"VMApple | boot attempt=", "disk_boot_attempt"},
	{"VMApple | guest powered off, both disks flushed", "guest_poweroff_flushed"},
	{"guest poweroff unconfirmed", "poweroff_unconfirmed"},
	{"restore clock mux_active=true", "restore_timer_handoff"},
	{"(optional): HostSystemTime", "host_time_optional_missing"},
	{"StartRestore capabilities RestoreLocalPolicy=true", "normal_policy_offered"},
	{"RestoreLocalPolicy signed reply prepared", "normal_policy_reply_prepared"},
	{"(optional): RestoreLocalPolicy", "optional_RestoreLocalPolicy_missing"},
	{"PurpleReverseProxy control ready version=2", "host_proxy_ready"},
	{"PurpleReverseProxy SOCKS greeting accepted", "proxy_method_selected"},
	{"PurpleReverseProxy SOCKS CONNECT", "proxy_connect_requested"},
	{"PurpleReverseProxy dial failed", "proxy_dial_failed"},
	{"PurpleReverseProxy SOCKS refused", "proxy_method_or_destination_refused"},
	{"PurpleReverseProxy HTTPS connected", "proxy_upstream_connected"},
	{"destination outside Apple HTTPS scope", "proxy_destination_refused"},
	{"Successfully spawned PurpleReverseProxy", "guest_proxy_spawned"},
	{"no PurpleReverseProxy service on this transport", "host_proxy_unavailable"},
	{"bootpolicy_update_remote_policy_nonce_begin: exit: success (0)", "remote_nonce_started"},
	{"bootpolicy_get_proposed_remote_policy_nonce_digest: exit: success (0)", "remote_nonce_digest_ready"},
	{"StartRestore capabilities RestoreLocalPolicy=false RecoveryOSLocalPolicy=true", "host_recovery_policy_only"},
	{"generate_default_local_policy checkpoint result=0 normal_requests=0 ", "normal_checkpoint_without_request"},
	{"boot payload partition=recovery ", "recovery_partition_read"},
	{"Remote Policy Reset: Success!", "remote_policy_reset"},
	{"preboot folder renamed: /mnt9/", "preboot_renamed"},
	{"proxy is not online", "proxy_offline"},
	{"Invalid proxy dictionary", "invalid_proxy"},
	{"Failed to issue UCRT:", "UCRT_issue_error"},
	{"Unsupported certificate type: 1.", "unsupported_certificate_type_1"},
	{"Retrieving production UCRT failed", "UCRT_failed"},
	{"Missing or invalid required option: SOCKSProxyHost", "missing_SOCKSProxyHost"},
	{"Retrieving production DCRT failed", "DCRT_failed"},
	{"] generate_default_local_policy", "policy_checkpoint"},
	{"requested RecoveryOSLocalPolicy (", "recovery_policy_request"},
	{"requested RestoreLocalPolicy (", "normal_policy_request"},
	{"Skipping local policy generation.", "generation_skipped"},
	{"bootpolicy_get_local_policy_ex: exit: file I/O", "policy_lookup_io"},
	{"volume has no local policy", "no_local_policy"},
	{"writing paired recoveryOS local policy", "paired_policy_write"},
	{"writing macOS local policy", "normal_policy_write"},
	{"accepted final restore status", "final_status_accepted"},
	{"final restore response acknowledged", "final_response_acknowledged"},
	{"late restore checkpoint \"cleanup_send_final_status\" failed", "late_cleanup_error"},
	{"writing system recoveryOS local policy", "recovery_policy_write"},
	{"Successfully returned after running apfs_sealvolume", "seal_completed"},
}

func (trace *provisioningTrace) Write(data []byte) (int, error) {
	size := len(data)

	for len(data) > 0 {
		line, tail, complete := bytes.Cut(data, []byte{'\n'})
		if len(line)+len(trace.pending) > 4096 {
			trace.oversized = true
		}

		if !trace.oversized {
			trace.pending = append(trace.pending, line...)
		}

		if !complete {
			break
		}

		if !trace.oversized {
			trace.observe(trace.pending)
		}

		clear(trace.pending)
		trace.pending = trace.pending[:0]
		trace.oversized = false
		data = tail
	}

	return size, nil
}

func (trace *provisioningTrace) observe(line []byte) {
	// The guest can emit CR-CR-LF through the serial console. PowerShell
	// normalizes that to two lines. Preserve indentation inside the XML.
	raw := bytes.Trim(line, "\r")

	line = bytes.TrimSpace(raw)
	if bytes.Equal(line, []byte(ucrtURL)) {
		trace.requests++
		trace.latestOutcome = "awaiting_response"
		trace.latestCheck = "unavailable"
		trace.latestFailure = false
		trace.latestRetry = false
		trace.latestAppleError = false
		trace.ucrtHTTP = 0
		trace.statusFromGuest = false
		trace.rejectedUCRT = false
	}

	switch {
	case bytes.Contains(line, []byte("avp_pka: unsupported host")):
		trace.pkaUnsupported = true
	case bytes.Contains(line, []byte("oik initialized")):
		trace.ownerKey = true
	case bytes.Contains(line, []byte("Host does not support restore attestation")) || bytes.Contains(line, []byte("(optional): RestoreAttestation")):
		trace.attestationMissing = true
	case bytes.Contains(line, []byte("Issuing UCRT request")):
		trace.issueStarted = true
	case bytes.HasPrefix(line, []byte("Retrieving production UCRT failed")) || ucrtBadRequest(line):
		trace.latestFailure = true
	}

	// These are independent milestones. A successful checkpoint can include
	// a skip, and recovery policy writes do not establish normal policy.
	switch {
	case bytes.Contains(line, []byte("entering ramrod_generate_default_local_policy")):
		trace.generator = true
	case bytes.Contains(line, []byte("BootPolicy: creating macOS local policy")):
		trace.creating = true
	case bytes.Contains(line, []byte("Generated a valid default local policy")):
		trace.defaultMarker = true
	case bytes.Contains(line, []byte("UCRT is missing.")):
		trace.missingUCRT = true
	case bytes.Contains(line, []byte("Issuing DCRT request")):
		trace.dcrtAttempt = true
	}

	pending := trace.exchange.pending

	// Snapshot before RESPONSE END clears the exchange. Store only fixed
	// categories and header presence, never the request or error identifier.
	if trace.exchange.response && bytes.Equal(line, []byte("----------RESPONSE END----------")) {
		trace.latestOutcome = trace.exchange.outcome()
		trace.latestCheck = trace.exchange.requestCheck
		trace.latestRetry = trace.exchange.retryAfter
		trace.latestAppleError = trace.exchange.appleError
	}

	trace.exchange.observe(raw, trace.machine, trace.warnings)

	if pending && trace.exchange.response {
		trace.responses++
	}

	trace.clock.observe(line, trace.warnings)

	if trace.exchange.response && trace.exchange.status != 0 {
		trace.ucrtHTTP = trace.exchange.status
		trace.statusFromGuest = false
	}

	switch {
	case bytes.HasPrefix(line, []byte("Failed to issue DCRT:")) && bytes.Contains(line, []byte("Unsupported certificate type: 1.")):
		trace.unsupported = true
	case bytes.Equal(line, []byte("Retrieving production DCRT failed, but proceeding anyways")):
		trace.dcrtFailed = true
		if trace.unsupported {
			trace.continuedDCRT.Store(true)
			fmt.Fprintln(trace.warnings, "VMApple | DCRT guest reports unsupported certificate type 1. Check DCRT checkpoint relay counters separately from UCRT.")
		}
	case bytes.Contains(line, []byte("Remote Policy Reset: Success!")):
		trace.nonceReset = true
	case bytes.Contains(line, []byte("writing macOS local policy")):
		trace.normalWrite = true
	case bytes.Contains(line, []byte("writing paired recoveryOS local policy")):
		trace.pairedWrite = true
	case bytes.Contains(line, []byte("writing system recoveryOS local policy")):
		trace.recoveryWrite = true
	case ucrtBadRequest(line):
		trace.rejectedUCRT = true
		// Some serial captures lose the response delimiter. Record only
		// this explicit guest error, never a status from another service.
		if trace.ucrtHTTP == 0 {
			trace.ucrtHTTP = http.StatusBadRequest
			trace.statusFromGuest = true
		}
	case !trace.warnedUCRT && bytes.HasPrefix(line, []byte("Retrieving production UCRT failed")):
		trace.warnedUCRT = true
		if trace.rejectedUCRT {
			fmt.Fprintln(trace.warnings, "VMApple | WARNING Apple UCRT request rejected (HTTP 400). Restore is continuing without production UCRT.")
		} else {
			fmt.Fprintln(trace.warnings, "VMApple | WARNING UCRT provisioning failed. Check the relay and activation response. Restore is continuing.")
		}
	case !trace.warnedSkip && bytes.Equal(line, []byte("Skipping local policy generation.")):
		trace.warnedSkip = true
		fmt.Fprintln(trace.warnings, "VMApple | WARNING normal LocalPolicy generation skipped. Check iSCPreboot before assuming macOS can start.")
	}
}

// Call only after cmd.Wait has drained stderr. The serial stream is
// independent of USB, and a zero checkpoint result can include a skip.
func (trace *provisioningTrace) summary(w io.Writer) {
	fmt.Fprintf(w, "VMApple | provisioning milestones UCRT_missing=%t DCRT_attempt=%t generator=%t macOS_create=%t default_success_marker=%t (serial only)\n", trace.missingUCRT, trace.dcrtAttempt, trace.generator, trace.creating, trace.defaultMarker)
	source := "unseen"

	if trace.statusFromGuest {
		source = "guest_error"
	} else if trace.ucrtHTTP != 0 {
		source = "response"
	}

	outcome := trace.latestOutcome
	if outcome == "" {
		outcome = "unseen"

		if trace.issueStarted || trace.latestFailure {
			outcome = "guest_attempt_only"
		}
	}

	if trace.statusFromGuest && trace.ucrtHTTP == 400 {
		outcome = "guest_reported_400"
	}

	fields := trace.latestCheck
	if fields == "" {
		fields = "unavailable"
	}

	fmt.Fprintf(w, "VMApple | UCRT last_outcome=%s request_fields=%s guest_failure=%t apple_error_id_present=%t retry_after_present=%t\n", outcome, fields, trace.latestFailure, trace.latestAppleError, trace.latestRetry)
	fmt.Fprintf(w, "VMApple | restore context owner_key_initialized=%t pka_unsupported_host=%t attestation_missing_marker=%t (markers only)\n", trace.ownerKey, trace.pkaUnsupported, trace.attestationMissing)
	fmt.Fprintf(w, "VMApple | UCRT requests_seen=%d responses_seen=%d last_http_source=%s (serial evidence)\n", trace.requests, trace.responses, source)
	fmt.Fprintf(w, "VMApple | provisioning UCRT_last_http=%d UCRT_failure_seen=%t remote_nonce_reset_seen=%t DCRT_failure_seen=%t DCRT_unsupported_type_1=%t normal_skip_seen=%t normal_write_seen=%t paired_write_seen=%t recovery_write_seen=%t (serial markers only, zero HTTP means unseen)\n",
		trace.ucrtHTTP, trace.warnedUCRT, trace.nonceReset, trace.dcrtFailed, trace.unsupported, trace.warnedSkip, trace.normalWrite, trace.pairedWrite, trace.recoveryWrite)
}

// Never echo arbitrary log lines. Restore logs can contain identity records,
// serial numbers, tickets and unrelated console data.
func (reads *bootReads) observe(line []byte) {
	if bytes.HasPrefix(line, []byte("VMApple | boot attempt=")) {
		*reads = nil

		return
	}

	rest, ok := bytes.CutPrefix(line, []byte("VMApple | boot payload partition="))
	if !ok || len(*reads) >= 256 || len(rest) > 128 {
		return
	}

	partition, fields, ok := strings.Cut(string(rest), " offset=0x")
	if !ok || (partition != "main" && partition != "recovery") {
		return
	}

	value, _, ok := strings.Cut(fields, " bytes=")
	offset, err := strconv.ParseUint(value, 16, 64)

	if !ok || err != nil || offset == 0 {
		return
	}

	if *reads == nil {
		*reads = make(bootReads)
	}

	(*reads)[offset] = partition
}

func (reads bootReads) match(payloads []bootExtents) string {
	match := "unknown"

	for _, payload := range payloads {
		if payload.partition != "" && reads[payload.iBoot] == payload.partition && reads[payload.kernel] == payload.partition {
			if match != "unknown" {
				return "ambiguous"
			}

			match = payload.partition + "/" + payload.volume
		}
	}

	return match
}

// Never carry an installer response, skipped checkpoint, or boot hint
// across files. The restore relay and disk VirtIO NIC are separate paths.
func (opts Options) provisionReports(dir string, state provisionState, w io.Writer) error {
	var result error

	sources := []provisionLogSource{{kind: "restore-log", path: opts.RestoreLog}, {kind: "runtime-log", path: opts.RuntimeLog}}

	for _, source := range sources {
		if source.path == "" {
			continue
		}

		fmt.Fprintf(w, "VMApple | evidence input=%s\n", source.kind)

		err := inspectRestoreLog(source.path, dir, volumeGroup(state.bank.volume), state.payloads, w)
		if err != nil {
			result = errors.Join(result, fmt.Errorf("%s: %w", source.kind, err))
		}
	}

	return result
}

func inspectRestoreLog(path, dir, group string, payloads []bootExtents, w io.Writer) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}

	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return err
	}

	if !info.Mode().IsRegular() || info.Size() > maxRestoreLogSize {
		return errors.New("expected a regular restore log up to 512 MiB")
	}

	var ecid uint64

	if dir != "" {
		ecid, err = machineECID(dir)
		if err != nil {
			return fmt.Errorf("reading local VM identity: %w", err)
		}
	}

	return policyTimeline(io.LimitReader(file, maxRestoreLogSize), group, ecid, payloads, w)
}

func ucrtBadRequest(line []byte) bool {
	return bytes.HasPrefix(line, []byte("Failed to issue UCRT:")) && bytes.Contains(line, []byte("Server error: 400 (bad request)"))
}

func policyTimeline(reader io.Reader, group string, ecid uint64, payloads []bootExtents, w io.Writer) error {
	trace := provisioningTrace{machine: ecid, warnings: w}

	var (
		evidence bootEvidence
		relay    certificateRelay
		diskBoot bool
	)

	seen := make(map[string]int, len(restoreLogMarkers)+2)
	activeWrite := []byte("_ramrod_write_active_nsih_file: writing /mnt9/" + group + "/boot/active")
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64<<10), 8<<20)

	line := 0
	selection := "unknown"

	for scanner.Scan() {
		line++
		data := scanner.Bytes()

		if line == 1 {
			data = bytes.TrimPrefix(data, []byte{0xff, 0xfe})
			data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
		}

		// Windows PowerShell Tee-Object can emit UTF-16LE. All markers are ASCII.
		if bytes.IndexByte(data, 0) >= 0 {
			data = bytes.ReplaceAll(data, []byte{0}, nil)
		}

		data = bytes.Trim(data, "\r")
		trace.observe(data)
		relay.observe(data)
		data = bytes.TrimSpace(data)
		evidence.observe(data)

		if bytes.HasPrefix(data, []byte("VMApple | boot attempt=")) {
			diskBoot = true
		}

		if seen["UCRT_http_400"] == 0 && ucrtBadRequest(data) {
			seen["UCRT_http_400"] = line
			fmt.Fprintf(w, "Restore evidence line=%d event=UCRT_http_400\n", line)
		}

		if seen[proxyStallEvent] == 0 && bytes.Contains(data, []byte("PurpleReverseProxy[")) {
			if bytes.Contains(data, []byte("Host-")) && bytes.Contains(data, []byte("after reading 0 bytes and writing 3 bytes")) {
				seen[proxyStallEvent] = line
				fmt.Fprintf(w, "Restore evidence line=%d event=%s (possible SOCKS greeting stall)\n", line, proxyStallEvent)
			}
		}

		for _, marker := range restoreLogMarkers {
			if seen[marker.event] == 0 && bytes.Contains(data, []byte(marker.token)) {
				seen[marker.event] = line
				fmt.Fprintf(w, "Restore evidence line=%d event=%s\n", line, marker.event)
			}
		}

		if group != "" && seen["selected_active_write"] == 0 && bytes.Contains(data, activeWrite) {
			seen["selected_active_write"] = line
			fmt.Fprintf(w, "Restore evidence line=%d event=selected_active_write\n", line)
		}

		_, value, ok := bytes.Cut(data, []byte(":boot-volume = "))
		if !ok || group == "" {
			continue
		}

		logGroup := volumeGroup(strings.TrimSpace(string(value)))
		if logGroup != "" {
			selection = strconv.FormatBool(strings.EqualFold(logGroup, group))
		}
	}

	err := scanner.Err()
	if err != nil {
		return fmt.Errorf("restore log: %w", err)
	}

	if len(seen) == 0 && len(evidence.reads) == 0 && trace.requests == 0 {
		return errors.New("no recognized restore events in supplied log")
	}

	fmt.Fprintf(w, "Restore log last_boot_group_matches=%s (markers only, check that the log belongs to this install)\n", selection)

	trace.summary(w)
	relay.report(w)

	if diskBoot {
		evidence.report(payloads, w)

		if trace.requests == 0 && trace.ucrtHTTP == 0 && !trace.warnedUCRT && seen["UCRT_attempt"] == 0 {
			fmt.Fprintln(w, "VMApple | No UCRT exchange visible in this log. Disk TCP activity cannot establish certificate issuance.")
		}
	}

	if len(evidence.reads) != 0 {
		fmt.Fprintf(w, "Last boot attempt iBoot+kernel offset match=%s (read evidence only, execution unverified)\n", evidence.reads.match(payloads))
	}

	if trace.latestOutcome == "bad_request_empty" {
		fmt.Fprintln(w, "VMApple | UCRT request reached an HTTP responder. No response body was declared. The rejection reason and device eligibility remain unknown.")
	}

	if seen["normal_policy_offered"] != 0 && seen["normal_policy_request"] == 0 {
		fmt.Fprintln(w, "Normal policy capability advertised. No synchronous provisioning request observed in this log.")
	} else if (seen["optional_RestoreLocalPolicy_missing"] != 0 || seen["host_recovery_policy_only"] != 0) && seen["normal_policy_request"] == 0 {
		fmt.Fprintln(w, "RestoreLocalPolicy was optional and unadvertised. No normal policy request was logged.")
	}

	skip := seen["generation_skipped"]
	if skip != 0 {
		fmt.Fprintln(w, "Restore log confirms skipped normal policy generation.")

		certFailure := seen["UCRT_failed"]
		if certFailure != 0 && certFailure < skip {
			rejected := seen["UCRT_http_400"]
			if rejected != 0 && rejected < certFailure {
				fmt.Fprintln(w, "UCRT failure preceded the skip. The guest reported HTTP 400 from the activation service. The reason for policy skipping remains unconfirmed.")
			} else {
				fmt.Fprintln(w, "UCRT failure preceded the skip. Check restore-time proxy and certificate provisioning. Causation unconfirmed.")
			}
		}
	}

	if seen["normal_checkpoint_without_request"] != 0 && skip != 0 && seen["normal_policy_request"] == 0 {
		fmt.Fprintln(w, "Normal policy checkpoint returned 0 without requesting provisioning. Checkpoint completion alone cannot confirm a policy write.")
	}

	if seen["recovery_policy_write"] != 0 && seen["normal_policy_write"] == 0 {
		fmt.Fprintln(w, "System recoveryOS policy write observed. No macOS policy write marker found.")
	}

	if seen["unsupported_certificate_type_1"] != 0 && seen["DCRT_failed"] != 0 {
		fmt.Fprintln(w, "DCRT reported unsupported certificate type 1. This is separate from the UCRT response.")
	}

	return nil
}
