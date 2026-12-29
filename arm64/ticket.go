package arm64

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"time"

	"howett.net/plist"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/ui"
)

const (
	productionCPFM      = 0x03 // Only secure production restores are supported.
	signingHost         = "gs.apple.com"
	signingURL          = "https://" + signingHost + "/TSS/controller?action=2"
	ticketResponseLimit = 4 << 20
	appleRootSHA        = "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024"
)

// DFU and the restore OS use the same private VM identity. Nonces and
// personalized tickets only live for this attempt.
type firmwareNonces struct {
	ap, sep []byte
	epoch   uint32
	cpfm    uint32
}

// Apple Root CA: https://www.apple.com/appleca/AppleIncRootCertificate.cer
//
//go:embed assets/apple-root-ca.pem
var appleRootPEM []byte

// The signing request and device tree share a nonzero 32-bit security domain.
func (session *restoreSession) securityDomain() (uint32, error) {
	raw, _ := session.media.erase["ApSecurityDomain"].(string)

	value, err := strconv.ParseUint(raw, 0, 32)
	if err != nil || value == 0 {
		return 0, errors.New("invalid ApSecurityDomain in build identity")
	}

	return uint32(value), nil
}

func (session *restoreSession) ticketIdentity() (dict, error) {
	identity := session.media.erase

	if session.nonces.cpfm != productionCPFM {
		return nil, errors.New("ticket requires secure production firmware")
	}

	if len(session.nonces.ap) != 32 || len(session.nonces.sep) != 20 || session.ecid == 0 {
		return nil, errors.New("incomplete personalization identity")
	}

	domain, err := session.securityDomain()
	if err != nil {
		return nil, err
	}

	data := dict{
		"@ApImg4Ticket":     true,
		"@UUID":             host.UUID(),
		"@VersionInfo":      "mago-" + session.version,
		"@HostPlatformInfo": runtime.GOOS,
		"ApProductionMode":  true,
		"ApSecurityDomain":  uint64(domain),
		"ApSecurityMode":    true,
		"ApECID":            session.ecid,
	}

	fields := [...]string{"ApChipID", "ApBoardID"}

	for _, key := range fields {
		val, _ := identity[key].(string)

		num, err := strconv.ParseUint(val, 0, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid %s in build identity", key)
		}

		data[key] = num
	}

	return data, nil
}

// Build personalization requests only from the authenticated 26C91 erase
// identity. Both tickets describe that identity, but the recovery ticket
// omits the restore and DFU boot chain.
func (session *restoreSession) ticketRequest(recovery bool) (dict, error) {
	data, err := session.ticketIdentity()
	if err != nil {
		return nil, err
	}

	data["ApNonce"] = session.nonces.ap
	data["SepNonce"] = session.nonces.sep

	identity := session.media.erase

	fields := [...]string{"UniqueBuildID", "Ap,OSLongVersion", "Ap,ProductMarketingVersion", "Ap,ProductType", "Ap,SDKPlatform", "Ap,Target", "Ap,TargetType"}

	for _, key := range fields {
		if identity[key] == nil {
			return nil, fmt.Errorf("missing %s in build identity", key)
		}

		data[key] = identity[key]
	}

	manifest, _ := identity["Manifest"].(dict)
	if manifest["OS"] == nil {
		return nil, errors.New("missing system image in manifest")
	}

	for name, value := range manifest {
		switch name {
		case "BaseSystem":
			continue
		case "Ap,rOSLogo1", "Ap,rOSLogo2", "AppleLogo", "LLB", "RecoveryMode", "RestoreDeviceTree", "RestoreKernelCache", "RestoreLogo", "RestoreRamDisk", "iBSS", "iBEC":
			if recovery {
				continue
			}
		}

		component, _ := value.(dict)

		digest, _ := component["Digest"].([]byte)
		if len(digest) != 48 {
			return nil, fmt.Errorf("invalid digest for %s", name)
		}

		entry := dict{"Digest": digest}

		if trusted, ok := component["Trusted"].(bool); ok {
			entry["Trusted"] = trusted
		}

		// Only production, secure Image4 requests are supported. Select
		// the corresponding actions from this component's manifest rules.
		info, _ := component["Info"].(dict)
		rules, _ := info["RestoreRequestRules"].([]any)

		for _, raw := range rules {
			rule, _ := raw.(dict)

			conditions, _ := rule["Conditions"].(dict)
			if !productionRule(conditions) {
				continue
			}

			actions, _ := rule["Actions"].(dict)

			for key, flag := range actions {
				if (key != "EPRO" && key != "ESEC") || flag != true {
					return nil, fmt.Errorf("unexpected rule for %s", name)
				}

				entry[key] = true
			}
		}

		if entry["ESEC"] != true {
			return nil, fmt.Errorf("missing security rule for %s", name)
		}

		data[name] = entry
	}

	return data, nil
}

// Install boots prefix the USB stream with the system IM4M's SHA-384 digest,
// followed by the security domain, chip epoch and DFU fusing mode as little-endian uint32s.
func (session *restoreSession) bootIdentity() ([]byte, error) {
	if session.media == nil {
		return nil, nil
	}

	domain, err := session.securityDomain()
	if err != nil {
		return nil, err
	}

	if session.nonces.cpfm != productionCPFM {
		return nil, errors.New("invalid VMApple chip fusing mode")
	}

	if session.nonces.epoch == 0 || session.nonces.epoch > 255 {
		return nil, errors.New("invalid VMApple chip epoch")
	}

	ticket, err := session.ticket(false)
	if err != nil {
		return nil, err
	}

	header := make([]byte, sha512.Size384, sha512.Size384+12)
	hash := sha512.Sum384(ticket)
	copy(header, hash[:])

	header = binary.LittleEndian.AppendUint32(header, domain)
	header = binary.LittleEndian.AppendUint32(header, session.nonces.epoch)
	header = binary.LittleEndian.AppendUint32(header, session.nonces.cpfm)

	return header, nil
}

func (session *restoreSession) ticket(recovery bool) ([]byte, error) {
	dst := &session.systemTicket
	name := "system"

	if recovery {
		dst = &session.recoveryTicket
		name = "RecoveryOS"
	}

	if *dst != nil {
		ui.Debug("VMApple | reusing %s ticket (%d bytes)", name, len(*dst))

		return *dst, nil
	}

	data, err := session.ticketRequest(recovery)
	if err != nil {
		return nil, err
	}

	if !ui.Quiet {
		ui.Log.Subf("Requesting a personalized %s Image4 ticket from Apple\n", name)
	}

	ticket, err := requestTicket(session.ctx, session.signing, data)
	if err != nil {
		return nil, fmt.Errorf("request to Apple signing service: %w", err)
	}

	*dst = ticket

	return ticket, nil
}

func readFirmwareNonces(ctx context.Context, self, dir string) (firmwareNonces, error) {
	rom, err := cachedFirmware(ctx)
	if err != nil {
		return firmwareNonces{}, err
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	cmd := arm64Command(ctx, self, "--single-process", "--ovm-arm64", "dfu", rom, dir)
	host.PrepareChild(cmd)

	data, err := cmd.Output()
	if err != nil {
		return firmwareNonces{}, err
	}

	return parseFirmwareNonces(string(data))
}

func parseFirmwareNonces(descriptor string) (firmwareNonces, error) {
	var values firmwareNonces

	for field := range strings.FieldsSeq(descriptor) {
		key, text, _ := strings.Cut(field, ":")

		var dst *[]byte

		switch key {
		case "CPFM":
			mode, err := strconv.ParseUint(text, 16, 8)
			if err != nil || len(text) != 2 || mode != productionCPFM || values.cpfm != 0 {
				return firmwareNonces{}, errors.New("unsupported or duplicate VMApple DFU fusing mode")
			}

			values.cpfm = uint32(mode)

			continue
		case "SCEP":
			epoch, err := strconv.ParseUint(text, 16, 8)
			if err != nil || len(text) != 2 || epoch == 0 || values.epoch != 0 {
				return firmwareNonces{}, errors.New("invalid or duplicate DFU chip epoch")
			}

			values.epoch = uint32(epoch)

			continue
		case "NONC":
			dst = &values.ap
		case "SNON":
			dst = &values.sep
		default:
			continue
		}

		data, err := hex.DecodeString(text)
		if err != nil || *dst != nil {
			return firmwareNonces{}, errors.New("invalid or duplicate DFU nonce")
		}

		*dst = data
	}

	if values.cpfm == 0 {
		return firmwareNonces{}, errors.New("missing DFU chip fusing mode")
	}

	if values.epoch == 0 {
		return firmwareNonces{}, errors.New("missing DFU chip epoch")
	}

	if len(values.ap) != 32 || len(values.sep) != 20 {
		return firmwareNonces{}, errors.New("missing or malformed VMApple DFU nonces")
	}

	return values, nil
}

func productionRule(conditions dict) bool {
	for name, value := range conditions {
		switch name {
		case "ApRawProductionMode", "ApCurrentProductionMode", "ApRawSecurityMode", "ApRequiresImage4":
			if value != true {
				return false
			}
		default:
			return false
		}
	}

	return len(conditions) > 0
}

// Windows may lack the Apple root. Trust it only for the signing host
// and keep the system roots and proxy settings for the ticket client.
func newSigningClient() (*http.Client, error) {
	block, _ := pem.Decode(appleRootPEM)
	if block == nil || host.Digest(block.Bytes) != appleRootSHA {
		return nil, errors.New("invalid embedded Apple root certificate")
	}

	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}

	roots, err := x509.SystemCertPool()
	if err != nil {
		return nil, err
	}

	roots.AddCertWithConstraint(root, func(chain []*x509.Certificate) error {
		return chain[0].VerifyHostname(signingHost)
	})

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}

	client := mediaClient()
	client.Transport = transport

	return client, nil
}

// Check the TLS connection before creating install disks. The controller
// handles POST, so even a 405 for HEAD confirms the handshake.
func checkSigningTLS(ctx context.Context, client *http.Client) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodHead, signingURL, nil)
	if err != nil {
		return err
	}

	resp, err := client.Do(req)
	if err != nil {
		return err
	}

	resp.Body.Close()
	ui.Debug("VMApple | TLS verified for %s (HEAD %d)", signingHost, resp.StatusCode)

	// The guest RTC is initially seeded from the host. A time hint from
	// this existing preflight is diagnostic only, never a clock source.
	date, err := http.ParseTime(resp.Header.Get("Date"))
	if err == nil {
		ui.Debug("VMApple | preflight signing_server_minus_host_ms=%d (HTTP Date includes network delay)", time.Until(date).Milliseconds())
	}

	return nil
}

func requestTicket(ctx context.Context, client *http.Client, data dict) ([]byte, error) {
	reply, err := requestPersonalization(ctx, client, data, "ApImg4Ticket")
	if err != nil {
		return nil, err
	}

	return reply["ApImg4Ticket"].([]byte), nil
}

// Updaters consume the complete response, including any component data.
// Ordinary boot objects only need the enclosed ApImg4Ticket.
func requestPersonalization(ctx context.Context, client *http.Client, data dict, ticket string) (dict, error) {
	body, err := plist.Marshal(data, plist.XMLFormat)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, signingURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Content-Type", `text/xml; charset="utf-8"`)
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	response, err := io.ReadAll(io.LimitReader(resp.Body, ticketResponseLimit+1))
	if err != nil {
		return nil, err
	}

	if len(response) > ticketResponseLimit {
		return nil, errors.New("oversized ticket response")
	}

	return parseTicket(response, ticket)
}

func parseTicket(data []byte, ticket string) (dict, error) {
	header, content, ok := bytes.Cut(data, []byte("&REQUEST_STRING="))
	status, detail, _ := strings.Cut(string(header), "&MESSAGE=")

	if status != "STATUS=0" || detail != "SUCCESS" || !ok {
		if strings.HasPrefix(status, "STATUS=") {
			return nil, fmt.Errorf("ticket refused (%.40q, %.160q)", status, detail)
		}

		return nil, errors.New("invalid ticket response")
	}

	var resp dict

	_, err := plist.Unmarshal(content, &resp)
	if err != nil {
		return nil, errors.New("invalid response property list")
	}

	manifest, _ := resp[ticket].([]byte)
	if !isManifest(manifest) {
		return nil, fmt.Errorf("response has no Image4 manifest for %s", ticket)
	}

	return resp, nil
}

// Check framing only. The Apple guest authenticates the ticket.
func isManifest(data []byte) bool {
	var item asn1.RawValue

	rest, err := asn1.Unmarshal(data, &item)
	if err != nil || len(rest) != 0 || item.Class != asn1.ClassUniversal {
		return false
	}

	return item.Tag == asn1.TagSequence && item.IsCompound && bytes.HasPrefix(item.Bytes, []byte("\x16\x04IM4M"))
}
