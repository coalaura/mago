package arm64

import (
	"bytes"
	"encoding/asn1"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"howett.net/plist"
)

const ucrtURL = "URL: https://tbsc.apple.com/ucrt/vend2"
const maxUCRTBody = 64 << 10

// A bounded, passive view of guest serial output. Never change the relayed
// request, log identifiers, persist the envelope, or echo parser errors.
type ucrtExchange struct {
	request, response, pending bool
	length, status             int
	body                       []byte
	headerID                   string
	post, xmlType, appleError  bool
	retryAfter, contentType    bool
	requestCheck               string
}

type ucrtEnvelope struct {
	ActivationInfoXML, RKCertification, RKSignature []byte
}

type ucrtDeviceID struct {
	UniqueDeviceID, SerialNumber string
}

type ucrtDeviceInfo struct {
	UniqueChipID                         uint64
	ProductType, BuildVersion            string
	DeviceClass, OSType                  string
	ModelNumber, ReleaseType, RegionInfo string
	SigningFuse                          bool
}

type ucrtInfo struct {
	DeviceID         ucrtDeviceID
	DeviceInfo       ucrtDeviceInfo
	UIKCertification map[string]any
}

// Compare two observations in the same exchange. This includes scheduling
// and network delay, so it is not an authoritative clock measurement.
type ucrtClock struct {
	guest time.Time
	// Only live callers supply a clock. Historical logs must never be
	// compared to the time at which they happen to be replayed.
	now               func() time.Time
	observed, started time.Time
	timerDelta        int64
	timerSeen         bool
	request, response bool
}

func (u *ucrtExchange) observe(line []byte, machine uint64, w io.Writer) {
	switch string(bytes.TrimSpace(line)) {
	case "---------REQUEST START---------":
		*u = ucrtExchange{}
	case ucrtURL:
		*u = ucrtExchange{request: true, length: -1}
	case "----------REQUEST END----------":
		if u.request {
			check := u.report(machine, w)
			clear(u.body)
			*u = ucrtExchange{pending: true, requestCheck: check}
		}
	case "---------RESPONSE START---------":
		clear(u.body)
		*u = ucrtExchange{response: u.pending, length: -1, requestCheck: u.requestCheck}
	case "----------RESPONSE END----------":
		if u.response {
			fmt.Fprintf(w, "UCRT response http_status=%d declared_body_bytes=%d apple_error_id_present=%t (HTTP response only)\n", u.status, u.length, u.appleError)
			fmt.Fprintf(w, "UCRT outcome request_fields=%s response=%s retry_after_present=%t content_type_present=%t (headers only)\n", u.requestCheck, u.outcome(), u.retryAfter, u.contentType)
			*u = ucrtExchange{}
		}
	default:
		if len(bytes.TrimSpace(line)) == 0 || (!u.request && !u.response) {
			return
		}

		// Verbose VP samples can appear in the middle of a multi-line XML body.
		if bytes.HasPrefix(line, []byte("VMApple | ")) || bytes.HasPrefix(line, []byte("PC=0x")) || bytes.HasPrefix(line, []byte("ARM64 | ")) {
			return
		}

		// Keep the original XML bytes separate from case-insensitive HTTP headers.
		if len(u.body) == 0 {
			line = bytes.TrimSpace(line)
		}

		name, value, header := bytes.Cut(line, []byte(":"))
		value = bytes.TrimSpace(value)

		if u.request && len(u.body) == 0 {
			if header && bytes.EqualFold(name, []byte("x-jmet-deviceid")) && len(value) <= 64 {
				u.headerID = string(value)
			}

			u.post = u.post || string(line) == "METHOD: POST"
			u.xmlType = u.xmlType || header && bytes.EqualFold(name, []byte("Content-Type")) && bytes.EqualFold(value, []byte("application/xml"))
		}

		if u.response && header && len(value) > 0 {
			switch {
			case bytes.EqualFold(name, []byte("X-Apple-Error-Id")):
				u.appleError = true
			case bytes.EqualFold(name, []byte("Retry-After")):
				u.retryAfter = true
			case bytes.EqualFold(name, []byte("Content-Type")):
				u.contentType = true
			}
		}

		if header && len(u.body) == 0 && bytes.EqualFold(name, []byte("Content-Length")) {
			size, err := strconv.ParseUint(string(value), 10, 31)
			if err == nil {
				u.length = int(size)
			}
		} else if u.response {
			value, ok := bytes.CutPrefix(line, []byte("HTTP Status Code: "))
			if ok {
				code, _, _ := strings.Cut(string(value), " ")

				status, err := strconv.Atoi(code)
				if err == nil && status >= 100 && status <= 599 {
					u.status = status
				}
			}
		} else if len(u.body) > 0 || bytes.HasPrefix(line, []byte("<?xml ")) {
			if len(u.body)+len(line)+1 > maxUCRTBody {
				clear(u.body)
				fmt.Fprintln(w, "UCRT request inspection skipped (size limit)")
				*u = ucrtExchange{pending: true, requestCheck: "unavailable"}

				return
			}

			u.body = append(append(u.body, line...), '\n')
		}
	}
}

func (u *ucrtExchange) outcome() string {
	switch {
	case u.status == 400 && u.length == 0:
		return "bad_request_empty"
	case u.status == 429:
		return "rate_limited"
	case u.status >= 500:
		return "server_error"
	case u.status >= 400:
		return "client_error"
	case u.status >= 300:
		return "redirect"
	case u.status >= 200:
		return "http_success_unverified"
	default:
		return "unknown"
	}
}

func (u *ucrtExchange) report(machine uint64, w io.Writer) string {
	var (
		envelope ucrtEnvelope
		info     ucrtInfo
	)

	decode := func(data []byte, dst any) bool {
		if !bytes.HasPrefix(data, []byte("<?xml ")) {
			return false
		}

		// Avoid deep recursive plist decoding of untrusted console text.
		decoder := xml.NewDecoder(bytes.NewReader(data))
		depth := 0

		for {
			token, err := decoder.Token()
			if errors.Is(err, io.EOF) {
				break
			}

			if err != nil {
				return false
			}

			switch token.(type) {
			case xml.StartElement:
				depth++
				if depth > 16 {
					return false
				}
			case xml.EndElement:
				depth--
			}
		}

		_, err := plist.Unmarshal(data, dst)
		return err == nil
	}

	if !decode(u.body, &envelope) || !decode(envelope.ActivationInfoXML, &info) {
		fmt.Fprintln(w, "UCRT request XML unavailable or incomplete in log")

		return "unavailable"
	}

	chip, id, _ := strings.Cut(info.DeviceID.UniqueDeviceID, "-")
	c, err1 := strconv.ParseUint(chip, 16, 64)
	ecid, err2 := strconv.ParseUint(id, 16, 64)
	serialOK := err2 == nil && ecid != 0 && info.DeviceID.SerialNumber == fmt.Sprintf("VM%010X", ecid&0xffffffffff)
	localMatch := "unknown"

	if machine != 0 && err2 == nil {
		localMatch = strconv.FormatBool(ecid == machine)
	}

	// The comma in the nonce key is a separator in plist struct tags.
	cert := info.UIKCertification
	nonce, _ := cert["Ap,RemotePolicyNonceHash"].([]byte)
	uik, _ := cert["UIKCertification"].([]byte)
	board, _ := cert["BoardId"].(uint64)
	cpid, _ := cert["ChipID"].(uint64)
	device := info.DeviceInfo
	same := len(chip) == 8 && len(id) == 16 && err1 == nil && err2 == nil && c == cpid && ecid != 0 && ecid == device.UniqueChipID
	model := board == 0x20 && cpid == 0xfe00 && device.ProductType == "VirtualMac2,1" && device.BuildVersion == IPSWBuild
	fmt.Fprintf(w, "UCRT request xml_bytes=%d declared_length_match=%t device_id_consistent=%t model_build_match=%t remote_nonce_hash_bytes=%d RK_cert_bytes=%d RK_signature_bytes=%d UIK_cert_bytes=%d serial_consistent=%t machine_ecid_match=%s (field checks only, signatures unchecked)\n", len(u.body), len(u.body) == u.length, same, model, len(nonce), len(envelope.RKCertification), len(envelope.RKSignature), len(uik), serialOK, localMatch)

	fmt.Fprintf(w, "UCRT identity chip_match=%t board_match=%t product_match=%t build_match=%t serial_format_match=%t model_match=%t region_match=%t release_restore=%t (expected Mago %s profile, eligibility unknown)\n",
		cpid == 0xfe00, board == 0x20, device.ProductType == "VirtualMac2,1", device.BuildVersion == IPSWBuild, serialOK, device.ModelNumber == "VM0001", device.RegionInfo == "D/A", device.ReleaseType == "Restore", IPSWBuild)

	headerMatch := "unknown"

	if u.headerID != "" {
		headerMatch = strconv.FormatBool(u.headerID == info.DeviceID.UniqueDeviceID)
	}

	profile := device.DeviceClass == "Mac" && device.OSType == "macOS" && device.ModelNumber == "VM0001" && device.RegionInfo == "D/A" && device.ReleaseType == "Restore"
	nonceReady := len(nonce) == 48 && len(bytes.Trim(nonce, "\x00")) > 0
	rkReady := certificationV2(envelope.RKCertification)
	uikReady := certificationV2(uik)
	sigReady := ucrtSequence(envelope.RKSignature) != nil
	fmt.Fprintf(w, "UCRT fields post=%t xml_type=%t header_id_match=%s restore_profile_match=%t signing_fuse=%t remote_nonce_present=%t rk_envelope_v2=%t uik_envelope_v2=%t signature_sequence=%t (structure only)\n",
		u.post, u.xmlType, headerMatch, profile, device.SigningFuse, nonceReady, rkReady, uikReady, sigReady)

	switch {
	case localMatch == "false" || headerMatch == "false" || !same || !serialOK || !model || !profile:
		return "identity_mismatch"
	case !u.post || !u.xmlType || u.length != len(u.body) || !nonceReady || !rkReady || !uikReady || !sigReady:
		return "incomplete_or_malformed"
	case localMatch == "unknown" || headerMatch == "unknown":
		return "partial_identity"
	default:
		return "structure_matches"
	}
}

// The two opaque certification blobs in 26C91 use a version and a sequence
// of five octet strings. Check framing only, without interpreting credentials.
func ucrtSequence(data []byte) []byte {
	var v asn1.RawValue

	rest, err := asn1.Unmarshal(data, &v)
	if err != nil || len(rest) != 0 || v.Class != asn1.ClassUniversal || v.Tag != asn1.TagSequence || !v.IsCompound || len(v.Bytes) == 0 {
		return nil
	}

	return v.Bytes
}

func certificationV2(data []byte) bool {
	var version int

	rest, err := asn1.Unmarshal(ucrtSequence(data), &version)
	if err != nil || version != 2 {
		return false
	}

	fields := ucrtSequence(rest)
	sizes := [...]int{32, 65, 16, 16, 0}

	for _, size := range sizes {
		var field []byte

		fields, err = asn1.Unmarshal(fields, &field)
		if err != nil || len(field) == 0 || size != 0 && len(field) != size {
			return false
		}
	}

	return len(fields) == 0
}

func (c *ucrtClock) observe(line []byte, w io.Writer) {
	if bytes.HasPrefix(line, []byte("VMApple | clock guest_ms=")) {
		_, raw, found := bytes.Cut(line, []byte(" guest_minus_host_ms="))
		if found {
			delta, err := strconv.ParseInt(string(raw), 10, 64)
			if err == nil {
				c.timerDelta = delta
				c.timerSeen = true
			}
		}

		return
	}

	v, ok := bytes.CutPrefix(line, []byte("com.apple.xpc.launchd|"))
	if ok && len(v) >= 19 {
		// Preserve fractional seconds if launchd printed them.
		end := 19

		if len(v) > 20 && v[19] == '.' {
			end = 20

			for end < len(v) && v[end] >= '0' && v[end] <= '9' {
				end++
			}
		}

		stamp, err := time.Parse(time.DateTime, string(v[:end]))
		if err == nil {
			c.guest = stamp
			if c.now != nil {
				c.observed = c.now()
			}
		}
	}

	switch string(line) {
	case "---------REQUEST START---------":
		c.request = false
		c.response = false
	case ucrtURL:
		c.request = true
		if c.now != nil {
			c.started = c.now()
			if !c.observed.IsZero() {
				fmt.Fprintf(w, "VMApple | UCRT host_minus_guest_sample_ms=%d sample_age_ms=%d (assumes guest log UTC)\n", c.observed.Sub(c.guest).Milliseconds(), c.started.Sub(c.observed).Milliseconds())
			}
		}
	case "---------RESPONSE START---------":
		c.response = c.request
		c.request = false
	case "----------RESPONSE END----------":
		*c = ucrtClock{now: c.now}
	default:
		if !c.response {
			return
		}

		name, date, ok := bytes.Cut(line, []byte(":"))
		if ok && bytes.EqualFold(name, []byte("Date")) {
			server, err := http.ParseTime(string(bytes.TrimSpace(date)))
			if err == nil {
				if !c.guest.IsZero() {
					fmt.Fprintf(w, "VMApple | UCRT server_date_minus_last_guest_log=%s (assumes UTC, includes request delay)\n", server.Sub(c.guest.Truncate(time.Second)))
				}

				if c.timerSeen {
					fmt.Fprintf(w, "VMApple | UCRT latest_timer_guest_minus_host_ms=%d\n", c.timerDelta)
				}

				if c.now != nil && !c.started.IsZero() {
					now := c.now()
					fmt.Fprintf(w, "VMApple | UCRT server_minus_host_ms=%d exchange_ms=%d (includes relay and serial delays)\n", server.Sub(now).Milliseconds(), now.Sub(c.started).Milliseconds())
				}

				c.response = false
			}
		}
	}
}
