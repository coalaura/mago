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
	warnings                            io.Writer
	pending                             []byte
	oversized                           bool
	unsupported, warnedUCRT, warnedSkip bool
	continuedDCRT                       atomic.Bool
}

var restoreLogMarkers = [...]restoreLogMarker{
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
	{"Remote Policy Reset: Success!", "remote_policy_reset"},
	{"preboot folder renamed: /mnt9/", "preboot_renamed"},
	{"proxy is not online", "proxy_offline"},
	{"Invalid proxy dictionary", "invalid_proxy"},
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
			trace.observe(bytes.TrimSpace(trace.pending))
		}

		trace.pending = trace.pending[:0]
		trace.oversized = false
		data = tail
	}

	return size, nil
}

func (trace *provisioningTrace) observe(line []byte) {
	switch {
	case bytes.HasPrefix(line, []byte("Failed to issue DCRT:")) && bytes.Contains(line, []byte("Unsupported certificate type: 1.")):
		trace.unsupported = true
	case trace.unsupported && bytes.Equal(line, []byte("Retrieving production DCRT failed, but proceeding anyways")):
		trace.continuedDCRT.Store(true)
	case !trace.warnedUCRT && bytes.HasPrefix(line, []byte("Retrieving production UCRT failed")):
		trace.warnedUCRT = true
		fmt.Fprintln(trace.warnings, "VMApple | WARNING UCRT provisioning failed. Check proxy negotiation and relay traffic. Restore is continuing.")
	case !trace.warnedSkip && bytes.Equal(line, []byte("Skipping local policy generation.")):
		trace.warnedSkip = true
		fmt.Fprintln(trace.warnings, "VMApple | WARNING normal LocalPolicy generation skipped. Check iSCPreboot before assuming macOS can start.")
	}
}

// Never echo arbitrary log lines. Restore logs can contain identity records,
// serial numbers, tickets and unrelated console data.
func inspectRestoreLog(path, group string, w io.Writer) error {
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

	return policyTimeline(io.LimitReader(file, maxRestoreLogSize), group, w)
}

func policyTimeline(reader io.Reader, group string, w io.Writer) error {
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

	if len(seen) == 0 {
		return errors.New("no recognized restore events in supplied log")
	}

	fmt.Fprintf(w, "Restore log last_boot_group_matches=%s (markers only, check that the log belongs to this install)\n", selection)

	if seen["optional_RestoreLocalPolicy_missing"] != 0 && seen["normal_policy_request"] == 0 {
		fmt.Fprintln(w, "RestoreLocalPolicy was optional and unadvertised. No normal policy request was logged.")
	}

	skip := seen["generation_skipped"]
	if skip != 0 {
		fmt.Fprintln(w, "Restore log confirms skipped normal policy generation.")

		certFailure := seen["UCRT_failed"]
		if certFailure != 0 && certFailure < skip {
			fmt.Fprintln(w, "UCRT failure preceded the skip. Check restore-time proxy and certificate provisioning. Causation unconfirmed.")
		}
	}

	return nil
}
