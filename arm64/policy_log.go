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
)

const maxRestoreLogSize = 512 << 20

type restoreLogMarker struct {
	token, event string
}

var restoreLogMarkers = [...]restoreLogMarker{
	{"(optional): RestoreLocalPolicy", "optional_RestoreLocalPolicy_missing"},
	{"PurpleReverseProxy control ready version=2", "host_proxy_ready"},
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
	{"requested RestoreLocalPolicy (", "normal_policy_request"},
	{"Skipping local policy generation.", "generation_skipped"},
	{"bootpolicy_get_local_policy_ex: exit: file I/O", "policy_lookup_io"},
	{"volume has no local policy", "no_local_policy"},
	{"writing system recoveryOS local policy", "recovery_policy_write"},
	{"Successfully returned after running apfs_sealvolume", "seal_completed"},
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

func policyTimeline(r io.Reader, group string, w io.Writer) error {
	seen := make(map[string]int, len(restoreLogMarkers)+1)
	activeWrite := "_ramrod_write_active_nsih_file: writing /mnt9/" + group + "/boot/active"
	scanner := bufio.NewScanner(r)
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

		for _, marker := range restoreLogMarkers {
			if seen[marker.event] == 0 && bytes.Contains(data, []byte(marker.token)) {
				seen[marker.event] = line
				fmt.Fprintf(w, "Restore evidence line=%d event=%s\n", line, marker.event)
			}
		}

		if group != "" && seen["selected_active_write"] == 0 && bytes.Contains(data, []byte(activeWrite)) {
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
