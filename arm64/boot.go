package arm64

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/ui"
)

// These are offsets in mago's raw AUX device, without a VZ container header.
const (
	bootSlotSize   = 2 << 20
	bootHeaderArea = 0x20000
	bootBankOffset = 10 << 20
	bootBankSize   = 16 << 10
)

type bootComponent struct {
	kind   string
	digest string
}

// SHA-256 of the complete IM4P objects, cross-checked against the 26C91 VMApple erase BuildManifest SHA-384 digests.
var bootComponents = [...]bootComponent{
	{kind: "illb", digest: "e1aec97c83163847e700264b713b79c2f800c63e8249ada3e3b0c25b5db395d2"},
	{kind: "logo", digest: "0c927d549073f05c6f707b58bebbf5a5c0ee6f6c35b7a873d8f4a2968d80b52d"},
}

func inspectBoot(dir, rom string) {
	file, err := os.Open(rom)
	if err == nil {
		data, err := io.ReadAll(io.LimitReader(file, 1<<20))
		file.Close()

		if err == nil {
			ui.Debug("VMApple | AVPBooter version=%s size=%d SHA-256=%s", booterVersion(data), len(data), host.Digest(data))
		}
	}

	aux, err := os.Open(filepath.Join(dir, "aux.img"))
	if err != nil {
		ui.Debug("VMApple | opening AUX for diagnostics: %v", err)

		return
	}

	defer aux.Close()

	identity, err := os.ReadFile(filepath.Join(dir, "ecid"))
	if err != nil {
		ui.Debug("VMApple | reading ECID: %v", err)

		return
	}

	ecid, err := strconv.ParseUint(strings.TrimSpace(string(identity)), 16, 64)
	if err != nil {
		ui.Debug("VMApple | invalid ECID")

		return
	}

	err = inspectBootSlots(aux, ecid)
	if err != nil {
		ui.Debug("VMApple | AUX layout: %v", err)
	}

	reportBootVariables(dir, "before")
}

func booterVersion(raw []byte) string {
	marker := "iBoot-"

	start := bytes.Index(raw, []byte(marker))
	if start < 0 {
		marker = "mBoot-"
		start = bytes.Index(raw, []byte(marker))
	}

	if start < 0 {
		return "unknown"
	}

	versionStart := start + len(marker)
	end := versionStart

	for end < len(raw) && end-start < 48 && (raw[end] == '.' || raw[end] >= '0' && raw[end] <= '9') {
		end++
	}

	if end == versionStart {
		return "unknown"
	}

	return string(raw[start:end])
}

func inspectBootSlots(aux io.ReaderAt, ecid uint64) error {
	headers := make([]byte, bootHeaderArea)

	_, err := aux.ReadAt(headers, 0)
	if err != nil {
		return err
	}

	var (
		found   int
		seen    [2]bool
		payload []byte
	)

	order := binary.LittleEndian

	for offset := 0; offset < len(headers); offset += 4096 {
		header := headers[offset : offset+64]
		if string(header[:4]) != "HUFA" {
			continue
		}

		version := order.Uint32(header[4:])
		generation := order.Uint32(header[8:])
		base := order.Uint32(header[12:])
		ui.Debug("VMApple | AUX HUFA header=%#x version=%d generation=%d payload=%#x", offset, version, generation, base)

		validBase := base == bootHeaderArea || base == bootHeaderArea+bootSlotSize
		if version != 1 || generation == 0 || !validBase {
			ui.Debug("VMApple | AUX header %#x uncommitted or unfamiliar", offset)

			continue
		}

		slot := (base - bootHeaderArea) / bootSlotSize
		if seen[slot] {
			continue
		}

		seen[slot] = true

		if payload == nil {
			payload = make([]byte, bootSlotSize)
		}

		_, err := aux.ReadAt(payload, int64(base))
		if err != nil {
			return err
		}

		summary, err := bootPayload(payload, ecid)
		if err != nil {
			ui.Debug("VMApple | AUX slot %d at %#x: %v", slot, base, err)

			continue
		}

		found++
		ui.Debug("VMApple | AUX slot %d at %#x: %s", slot, base, summary)
	}

	if found == 0 {
		return errors.New("no recognized committed HUFA/LLB/logo set, continuing with firmware")
	}

	return nil
}

// Check the LLB and adjacent logo framing. The guest authenticates the signed objects.
func bootPayload(data []byte, ecid uint64) (string, error) {
	var ticket []byte

	nonceState := "unknown"

	parts := make([]string, 0, len(bootComponents)+2)

	for index, component := range bootComponents {
		var (
			envelope image4Envelope
			payload  im4p
		)

		rest, err := asn1.Unmarshal(data, &envelope)
		if err != nil || envelope.Magic != "IMG4" {
			return "", fmt.Errorf("expected IMG4 for %s", component.kind)
		}

		raw := envelope.Payload.FullBytes

		tail, err := asn1.Unmarshal(raw, &payload)
		if err != nil || len(tail) != 0 || payload.Magic != "IM4P" || payload.Kind != component.kind || len(payload.Payload) == 0 {
			return "", fmt.Errorf("expected IM4P %s", component.kind)
		}

		manifest := envelope.Manifest
		if manifest.Class != asn1.ClassContextSpecific || manifest.Tag != 0 || !manifest.IsCompound || !isManifest(manifest.Bytes) {
			return "", fmt.Errorf("invalid %s manifest", component.kind)
		}

		if index == 0 {
			ticket = manifest.Bytes
			nonceState = bootNonceSummary(data[:len(data)-len(rest)], ticket)
		} else if !bytes.Equal(ticket, manifest.Bytes) {
			return "", errors.New("LLB and logo have different tickets")
		}

		match := host.Digest(raw) == component.digest
		parts = append(parts, fmt.Sprintf("%s=%d bytes (%s match=%t)", component.kind, len(data)-len(rest), IPSWBuild, match))
		data = rest
	}

	parts = append(parts, ticketIdentitySummary(ticket, ecid), "LLB nonce="+nonceState)
	return strings.Join(parts, ", "), nil
}

func bootNonceSummary(data, ticket []byte) string {
	image, err := parseBootImage(data)
	if err != nil {
		return "unknown"
	}

	hash, ok := ticketNonce(ticket)
	if !ok {
		return "unknown"
	}

	switch {
	case hash == bootNonceHash(image.nonce):
		return "match"
	case image.nonce == [8]byte{}:
		return "zero/mismatch (retry with --repair-boot)"
	default:
		return "mismatch"
	}
}

func reportBootVariables(dir, phase string) {
	aux, err := os.Open(filepath.Join(dir, "aux.img"))
	if err != nil {
		ui.Debug("VMApple | opening NVRAM: %v", err)

		return
	}

	defer aux.Close()

	banks := make([]byte, chrpBankCount*chrpSize)

	_, err = aux.ReadAt(banks, bootBankOffset)
	if err != nil {
		ui.Debug("VMApple | reading NVRAM: %v", err)

		return
	}

	if string(banks[:4]) == "3VVN" {
		ui.Debug("VMApple | NVV3 %s boot: %s", phase, bootVariables(banks[:bootBankSize]))

		return
	}

	for index := range chrpBankCount {
		bank := banks[index*chrpSize : (index+1)*chrpSize]
		if len(bytes.Trim(bank, "\x00")) == 0 {
			continue
		}

		info, err := parseCHRP(bank)
		if err != nil {
			ui.Debug("VMApple | CHRP bank %d %s boot: %v", index, phase, err)

			continue
		}

		ui.Debug("VMApple | CHRP bank %d %s boot: %s", index, phase, info)
	}
}

// XNU IONVRAMV3Handler uses packed 24-byte store and 36-byte variable
// headers. Read only the active, CRC-checked diagnostic records.
func bootVariables(bank []byte) string {
	order := binary.LittleEndian
	if len(bank) != bootBankSize || string(bank[:4]) != "3VVN" || order.Uint32(bank[4:]) != bootBankSize {
		return "empty or unrecognized bank"
	}

	values := []string{fmt.Sprintf("generation=%d", order.Uint32(bank[8:]))}

	for buf := bank[24:]; len(buf) >= 36; {
		marker := order.Uint16(buf)
		if marker == 0xffff {
			break
		}

		if marker != 0x55aa {
			return strings.Join(values, " ") + " (unrecognized record)"
		}

		nameLen := int(order.Uint32(buf[8:]))
		size := int(order.Uint32(buf[12:]))
		body := buf[36:]

		if nameLen <= 0 || nameLen > len(body) || size < 0 || size > len(body)-nameLen {
			return strings.Join(values, " ") + " (invalid record lengths)"
		}

		name := string(bytes.TrimSuffix(body[:nameLen], []byte{0}))
		data := body[nameLen : nameLen+size]
		active := buf[2] == 0x7f
		crc := order.Uint32(buf[32:])
		buf = body[nameLen+size:]

		if !active {
			continue
		}

		switch name {
		case "boot-command":
			if crc32.ChecksumIEEE(data) != crc {
				continue
			}

			// Only log known recovery commands.
			command := bytes.TrimSuffix(data, []byte{0})

			switch string(command) {
			case "recover-system", "recover":
				values = append(values, name+"="+string(command))
			}
		case "auto-boot", "boot-fail-count", "iboot-failure-reason", "recovery-boot-mode", "bootdelay":
			var value string

			isDecimalDelay := name == "bootdelay" && size > 0 && size <= 8 && len(bytes.Trim(data, "0123456789")) == 0

			switch {
			case crc32.ChecksumIEEE(data) != crc:
				value = "invalid CRC"
			case bytes.Equal(data, []byte("true")), bytes.Equal(data, []byte("false")), isDecimalDelay:
				value = string(data)
			case size > 0 && size <= 16:
				value = fmt.Sprintf("0x%x", data)
			default:
				value = fmt.Sprintf("%d bytes", size)
			}

			values = append(values, name+"="+value)
		}
	}

	return strings.Join(values, " ")
}
