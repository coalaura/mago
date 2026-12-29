package arm64

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"howett.net/plist"
)

const maxUCRTBody = 64 << 10

// Only inspect the serial transcript on explicit --restore-log. Do not retain
// activation data beyond the request or echo any identifiers or parser errors.
type ucrtExchange struct {
	request, response, pending bool
	length, status             int
	body                       []byte
}

type ucrtEnvelope struct {
	ActivationInfoXML, RKCertification, RKSignature []byte
}

type ucrtDeviceID struct {
	UniqueDeviceID, SerialNumber string
}

type ucrtDeviceInfo struct {
	UniqueChipID              uint64
	ProductType, BuildVersion string
}

type ucrtInfo struct {
	DeviceID         ucrtDeviceID
	DeviceInfo       ucrtDeviceInfo
	UIKCertification map[string]any
}

// Compare two observations in the same exchange. This includes scheduling
// and network delay, so it is not an authoritative clock measurement.
type ucrtClock struct {
	guest             time.Time
	request, response bool
}

func (u *ucrtExchange) observe(line []byte, machine uint64, w io.Writer) {
	switch string(line) {
	case "---------REQUEST START---------":
		*u = ucrtExchange{}
	case "URL: https://tbsc.apple.com/ucrt/vend2":
		*u = ucrtExchange{request: true, length: -1}
	case "----------REQUEST END----------":
		if u.request {
			u.report(machine, w)
			*u = ucrtExchange{pending: true}
		}
	case "---------RESPONSE START---------":
		u.response = u.pending
		u.pending = false
		u.length = -1
	case "----------RESPONSE END----------":
		if u.response {
			fmt.Fprintf(w, "UCRT response http_status=%d declared_body_bytes=%d\n", u.status, u.length)
			*u = ucrtExchange{}
		}
	default:
		if len(line) == 0 || (!u.request && !u.response) {
			return
		}

		value, ok := bytes.CutPrefix(line, []byte("Content-Length: "))
		if ok {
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
				fmt.Fprintln(w, "UCRT request inspection skipped (size limit)")
				*u = ucrtExchange{pending: true}

				return
			}

			u.body = append(append(u.body, line...), '\n')
		}
	}
}

func (u *ucrtExchange) report(machine uint64, w io.Writer) {
	var (
		envelope ucrtEnvelope
		info     ucrtInfo
	)

	decode := func(data []byte, dst any) bool {
		if !bytes.HasPrefix(data, []byte("<?xml ")) {
			return false
		}

		_, err := plist.Unmarshal(data, dst)
		return err == nil
	}

	if !decode(u.body, &envelope) || !decode(envelope.ActivationInfoXML, &info) {
		fmt.Fprintln(w, "UCRT request XML unavailable or incomplete in log")

		return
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
	same := err1 == nil && err2 == nil && c == cpid && ecid != 0 && ecid == device.UniqueChipID
	model := board == 0x20 && cpid == 0xfe00 && device.ProductType == "VirtualMac2,1" && device.BuildVersion == IPSWBuild
	fmt.Fprintf(w, "UCRT request xml_bytes=%d declared_length_match=%t device_id_consistent=%t model_build_match=%t remote_nonce_hash_bytes=%d RK_cert_bytes=%d RK_signature_bytes=%d UIK_cert_bytes=%d serial_consistent=%t machine_ecid_match=%s (field checks only, signatures unchecked)\n", len(u.body), len(u.body) == u.length, same, model, len(nonce), len(envelope.RKCertification), len(envelope.RKSignature), len(uik), serialOK, localMatch)
}

func (c *ucrtClock) observe(line []byte, w io.Writer) {
	v, ok := bytes.CutPrefix(line, []byte("com.apple.xpc.launchd|"))
	if ok && len(v) >= 19 {
		stamp, err := time.Parse(time.DateTime, string(v[:19]))
		if err == nil {
			c.guest = stamp
		}
	}

	switch string(line) {
	case "---------REQUEST START---------":
		c.request = false
		c.response = false
	case "URL: https://tbsc.apple.com/ucrt/vend2":
		c.request = true
	case "---------RESPONSE START---------":
		c.response = c.request
		c.request = false
	case "----------RESPONSE END----------":
		*c = ucrtClock{}
	default:
		if !c.response || c.guest.IsZero() {
			return
		}

		date, ok := bytes.CutPrefix(line, []byte("Date: "))
		if ok {
			server, err := http.ParseTime(string(date))
			if err == nil {
				fmt.Fprintf(w, "VMApple | UCRT server_date_minus_last_guest_log=%s (assumes UTC, includes request delay)\n", server.Sub(c.guest))
				c.response = false
			}
		}
	}
}
