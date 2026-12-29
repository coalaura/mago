package arm64

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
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

// Child stderr and the USB restore transport are independent streams. Match
// fixed markers without retaining complete logs or logging identity values.
type provisioningTrace struct {
	clock                               ucrtClock
	exchange                            ucrtExchange
	machine                             uint64
	ucrtHTTP                            int
	nonceReset, normalWrite             bool
	pairedWrite, recoveryWrite          bool
	dcrtFailed                          bool
	warnings                            io.Writer
	pending                             []byte
	oversized                           bool
	unsupported, warnedUCRT, warnedSkip bool
	rejectedUCRT                        bool
	continuedDCRT                       atomic.Bool
}

// Compare both first extents against one candidate and one firmware attempt.
// A partition read alone cannot identify the boot volume.
type bootExtents struct {
	partition, volume string
	iBoot, kernel     uint64
}

type bootReads map[uint64]string

var restoreLogMarkers = [...]restoreLogMarker{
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
			// Keep the original XML indentation for the Content-Length check.
			raw := bytes.TrimSuffix(trace.pending, []byte{'\r'})
			trace.exchange.observe(raw, trace.machine, trace.warnings)
			trace.observe(bytes.TrimSpace(raw))
		}

		clear(trace.pending)
		trace.pending = trace.pending[:0]
		trace.oversized = false
		data = tail
	}

	return size, nil
}

func (trace *provisioningTrace) observe(line []byte) {
	trace.clock.observe(line, trace.warnings)

	if trace.exchange.response && trace.exchange.status != 0 {
		trace.ucrtHTTP = trace.exchange.status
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

	ecid, err := machineECID(dir)
	if err != nil {
		return fmt.Errorf("reading local VM identity: %w", err)
	}

	return policyTimeline(io.LimitReader(file, maxRestoreLogSize), group, ecid, payloads, w)
}

func ucrtBadRequest(line []byte) bool {
	return bytes.HasPrefix(line, []byte("Failed to issue UCRT:")) && bytes.Contains(line, []byte("Server error: 400 (bad request)"))
}

func policyTimeline(reader io.Reader, group string, ecid uint64, payloads []bootExtents, w io.Writer) error {
	var (
		exchange ucrtExchange
		clock    ucrtClock
		boot     bootReads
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

		// Windows PowerShell Tee-Object can emit UTF-16LE. All markers are ASCII.
		if bytes.IndexByte(data, 0) >= 0 {
			data = bytes.ReplaceAll(data, []byte{0}, nil)
		}

		data = bytes.TrimSuffix(data, []byte{'\r'})
		exchange.observe(data, ecid, w)
		clock.observe(data, w)
		boot.observe(data)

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

	if len(seen) == 0 && len(boot) == 0 {
		return errors.New("no recognized restore events in supplied log")
	}

	fmt.Fprintf(w, "Restore log last_boot_group_matches=%s (markers only, check that the log belongs to this install)\n", selection)

	if len(boot) != 0 {
		fmt.Fprintf(w, "Last boot attempt iBoot+kernel offset match=%s (read evidence only, execution unverified)\n", boot.match(payloads))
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
