package arm64

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/adler32"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/coalaura/mago/internal/ui"
)

// The direct restore kernel consumes one 16 KiB NVV3 store. The installed
// vma2 firmware uses two alternating 512 KiB CHRP banks in the same region.
const (
	chrpSize        = 512 << 10
	chrpBankCount   = 2
	systemStart     = 384 << 10
	bootStateOffset = 16 << 20
	systemID        = "40A0DDD2-77F8-4392-B4A3-1E7304206516"
	commonID        = "7C436110-AB2A-4BBB-A880-FE41995C9F82"
)

type chrpSection struct {
	offset, size int
	signature    byte
	name         string
}

type bankInfo struct {
	gen             uint32
	volume          string
	count           int
	command, reason string
	failureOnly     bool
}

type nvramVariable struct {
	namespace int
	name      string
}

var (
	le       = binary.LittleEndian
	uuidName = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

func (info bankInfo) String() string {
	summary := fmt.Sprintf("generation=%d records=%d", info.gen, info.count)

	if info.volume != "" {
		summary += fmt.Sprintf(" boot-volume=%08x group=%s", crc32.ChecksumIEEE([]byte(info.volume)), volumeGroup(info.volume))
	}

	if info.command != "" {
		summary += " boot-command=" + info.command
	}

	if info.reason != "" {
		summary += " iboot-failure-reason=" + info.reason
	}

	return summary
}

func guid(data []byte, mixed bool) string {
	var order binary.ByteOrder = binary.BigEndian

	if mixed {
		order = le
	}

	return fmt.Sprintf("%08X-%04X-%04X-%X-%X", order.Uint32(data), order.Uint16(data[4:]), order.Uint16(data[6:]), data[8:10], data[10:16])
}

func volumeGroup(volume string) string {
	parts := strings.SplitN(volume, ":", 3)
	if len(parts) != 3 || !uuidName.MatchString(parts[0]) || !uuidName.MatchString(parts[1]) || !uuidName.MatchString(parts[2]) {
		return ""
	}

	return strings.ToUpper(parts[2])
}

func chrpHeader(section chrpSection) [16]byte {
	var header [16]byte

	header[0] = section.signature
	le.PutUint16(header[2:], uint16(section.size/16))
	copy(header[4:], section.name)
	sum := 0

	for _, value := range header {
		sum += int(value)
	}

	header[1] = byte((sum-1)%255 + 1)

	return header
}

func chrpLayout(bank []byte, write bool) bool {
	sections := [...]chrpSection{
		{offset: 0, size: 32, signature: 0x5a, name: "nvram"},
		{offset: 32, size: systemStart - 32, signature: 0x71, name: "common"},
		{offset: systemStart, size: chrpSize - systemStart, signature: 0x70, name: "system"},
	}

	for _, section := range sections {
		header := chrpHeader(section)
		stored := bank[section.offset : section.offset+len(header)]

		if write {
			copy(stored, header[:])
		} else if !bytes.Equal(stored, header[:]) {
			return false
		}
	}

	return true
}

func appendCHRP(dst, value []byte) []byte {
	for len(value) > 0 {
		current := value[0]
		count := 1

		if current == 0 || current == 255 {
			for count < 126 && count < len(value) && value[count] == current {
				count++
			}

			dst = append(dst, 255, (current&128)|byte(count))
		} else {
			dst = append(dst, current)
		}

		value = value[count:]
	}

	return append(dst, 0)
}

// Never expose binary variables or arbitrary guest strings to the host console.
func parseCHRP(bank []byte) (bankInfo, error) {
	var info bankInfo

	if len(bank) != chrpSize || !chrpLayout(bank, false) || le.Uint32(bank[16:]) != adler32.Checksum(bank[20:]) {
		return info, errors.New("invalid CHRP header or checksum")
	}

	info.gen = le.Uint32(bank[20:])
	info.failureOnly = true
	namespaces := [...][]byte{bank[48:systemStart], bank[systemStart+16:]}

	for namespace, part := range namespaces {
		for len(part) > 0 && part[0] != 0 {
			record, rest, ok := bytes.Cut(part, []byte{0})
			key, value, sep := bytes.Cut(record, []byte{'='})

			if !ok || !sep || len(key) == 0 {
				return info, errors.New("invalid CHRP record")
			}

			part = rest
			info.count++

			switch string(key) {
			case "boot-volume":
				if info.volume != "" || volumeGroup(string(value)) == "" || namespace != 1 {
					return info, errors.New("ambiguous CHRP boot-volume")
				}

				info.volume = string(value)
				info.failureOnly = false
			case "boot-command":
				if string(value) == "recover" || string(value) == "recover-system" {
					info.command = string(value)
				} else {
					info.failureOnly = false
				}
			case "iboot-failure-reason":
				if len(value) <= 16 && len(bytes.Trim(value, "0123456789xabcdefABCDEF")) == 0 {
					info.reason = string(value)
				}
			case "recovery-boot-mode", "recovery-reason", "failboot-breadcrumbs":
			default:
				info.failureOnly = false
			}
		}

		if len(bytes.Trim(part, "\x00")) != 0 {
			info.failureOnly = false
		}
	}

	info.failureOnly = info.failureOnly && info.reason == "0x65" && info.command != ""

	return info, nil
}

// Preserve record order within each namespace. Both GUID byte orders have
// appeared in restore data. Reject collisions after normalizing names.
func convertNVV3(data []byte) ([]byte, bankInfo, error) {
	var info bankInfo

	if len(data) != bootBankSize || string(data[:4]) != "3VVN" || le.Uint32(data[4:]) != bootBankSize {
		return nil, info, errors.New("expected a 16 KiB NVV3 store")
	}

	var parts [2][]byte

	seen := make(map[nvramVariable]struct{})

	invalidNameChar := func(char rune) bool {
		return char < 33 || char > 126 || char == '='
	}

	for remaining := data[24:]; len(remaining) > 0; {
		if remaining[0] == 255 && len(bytes.Trim(remaining, "\xff")) == 0 {
			break
		}

		if len(remaining) < 36 || le.Uint16(remaining) != 0x55aa {
			return nil, info, errors.New("invalid NVV3 record header")
		}

		nameSize := int(le.Uint32(remaining[8:]))
		valueSize := int(le.Uint32(remaining[12:]))

		if nameSize <= 0 || nameSize > len(remaining)-36 || valueSize < 0 || valueSize > len(remaining)-36-nameSize {
			return nil, info, errors.New("invalid NVV3 lengths")
		}

		entry := remaining[:36+nameSize+valueSize]
		remaining = remaining[len(entry):]

		if entry[2] != 0x7f {
			continue
		}

		name := string(bytes.TrimSuffix(entry[36:36+nameSize], []byte{0}))
		if name == "" || strings.IndexFunc(name, invalidNameChar) >= 0 {
			return nil, info, errors.New("invalid NVV3 name")
		}

		value := entry[36+nameSize:]
		if crc32.ChecksumIEEE(value) != le.Uint32(entry[32:]) {
			return nil, info, errors.New("active NVV3 CRC mismatch")
		}

		id := guid(entry[16:32], false)
		mixed := guid(entry[16:32], true)
		part := 0

		switch {
		case id == systemID || mixed == systemID:
			part = 1
		case id == commonID || mixed == commonID:
		default:
			name = id + ":" + name
		}

		key := nvramVariable{namespace: part, name: name}
		if _, exists := seen[key]; exists {
			return nil, info, errors.New("duplicate NVV3 variable")
		}

		seen[key] = struct{}{}
		parts[part] = append(parts[part], name...)
		parts[part] = append(parts[part], '=')
		parts[part] = appendCHRP(parts[part], value)
	}

	if len(parts[0]) >= systemStart-48 || len(parts[1]) >= chrpSize-systemStart-16 {
		return nil, info, errors.New("CHRP capacity exceeded")
	}

	out := make([]byte, chrpSize)
	chrpLayout(out, true)
	copy(out[20:], data[8:12])
	copy(out[48:], parts[0])
	copy(out[systemStart+16:], parts[1])
	le.PutUint32(out[16:], adler32.Checksum(out[20:]))

	info, err := parseCHRP(out)
	if err != nil || info.volume == "" || info.count != len(seen) {
		return nil, info, errors.New("invalid conversion or missing system boot-volume")
	}

	return out, info, nil
}

func readAux(dir, name string) ([]byte, error) {
	path, err := validateRestoreFile(dir, name, restoreDisks[0].size)
	if err != nil {
		return nil, err
	}

	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}

	defer file.Close()

	data := make([]byte, restoreDisks[0].size)
	_, err = io.ReadFull(file, data)

	return data, err
}

func bankPair(aux []byte) []byte {
	return aux[bootBankOffset : bootBankOffset+chrpBankCount*chrpSize]
}

func planNVRAM(current, source []byte) ([]auxChange, bankInfo, error) {
	var empty bankInfo

	pair := bankPair(source)
	if len(bytes.Trim(pair[bootBankSize:], "\x00")) != 0 {
		return nil, empty, errors.New("unexpected data following NVV3 or populated second bank")
	}

	bank, info, err := convertNVV3(pair[:bootBankSize])
	if err != nil {
		return nil, empty, err
	}

	live := bankPair(current)
	if !bytes.Equal(live, pair) {
		for index := range chrpBankCount {
			liveBank := live[index*chrpSize : (index+1)*chrpSize]
			if len(bytes.Trim(liveBank, "\x00")) == 0 {
				continue
			}

			previous, err := parseCHRP(liveBank)
			if err != nil {
				return nil, empty, err
			}

			if previous.volume == info.volume {
				return nil, empty, errors.New("already migrated, omit --nvram-from to keep the current bank")
			}

			if !previous.failureOnly {
				return nil, empty, errors.New("refusing to overwrite populated CHRP state")
			}
		}
	}

	banks := make([]byte, chrpBankCount*chrpSize)
	copy(banks, bank)

	changes := make([]auxChange, 0, 2)
	changes = append(changes, auxChange{offset: bootBankOffset, data: banks})

	state := source[bootStateOffset : bootStateOffset+512]
	if !bytes.Equal(current[bootStateOffset:bootStateOffset+512], state) {
		changes = append(changes, auxChange{offset: bootStateOffset, data: state})
	}

	return changes, info, nil
}

func currentCHRP(banks []byte, preview bool) (bankInfo, error) {
	var (
		latest bankInfo
		empty  bankInfo
	)

	for index := range chrpBankCount {
		bank := banks[index*chrpSize : (index+1)*chrpSize]
		if len(bytes.Trim(bank, "\x00")) == 0 {
			continue
		}

		info, err := parseCHRP(bank)
		if err != nil {
			return empty, err
		}

		if preview {
			fmt.Printf("CHRP bank %d %s\n", index, info)
		}

		if info.gen >= latest.gen {
			latest = info
		}
	}

	if latest.volume == "" && !preview {
		return empty, errors.New("no boot-volume, supply --nvram-from with the original AUX backup")
	}

	return latest, nil
}

// A missing nonce blocks writes, but we can still inspect the original
// NVV3 selection after checking the slot identity. Never import a ticket.
func prepareNVRAM(dir, backup string, preview bool) (bankInfo, error) {
	var empty bankInfo

	current, err := readAux(dir, "aux.img")
	if err != nil {
		return empty, err
	}

	source := current

	if backup != "" {
		localName := filepath.IsLocal(backup) && filepath.Base(backup) == backup && !strings.ContainsAny(backup, `:/\`)
		backupName := strings.HasPrefix(backup, "aux-before-boot-") && strings.HasSuffix(backup, ".img")

		if !localName || !backupName {
			return empty, errors.New("expected an aux-before-boot-*.img filename inside the installation")
		}

		source, err = readAux(dir, backup)
		if err != nil {
			return empty, err
		}
	} else if string(bankPair(current)[:4]) != "3VVN" {
		return currentCHRP(bankPair(current), preview)
	}

	session, err := newRestoreSession(dir, nil, nil, "")
	if err != nil {
		return empty, err
	}

	slot, err := readBootSlot(current, session.ecid)
	if err != nil {
		return empty, err
	}

	needed, err := slot.needsRepair()
	if err != nil {
		return empty, err
	}

	if needed && !preview {
		return empty, errors.New("current AUX needs boot repair before migration")
	}

	if needed {
		hash, _ := ticketNonce(slot.images[0].Manifest.Bytes)
		fmt.Printf("LLB repair required before migration, matching_logo_nonce=%t (read-only preview)\n", hash == bootNonceHash(slot.images[1].nonce))
	}

	if backup != "" {
		_, err = readBootSlot(source, session.ecid)
		if err != nil {
			return empty, fmt.Errorf("checking backup identity: %w", err)
		}
	}

	changes, info, err := planNVRAM(current, source)
	if err != nil {
		return empty, err
	}

	if preview {
		fmt.Printf("NVV3 -> CHRP preview %s (no writes)\n", info)

		return info, nil
	}

	file, err := os.OpenFile(filepath.Join(dir, "aux.img"), os.O_RDWR, 0)
	if err != nil {
		return empty, err
	}

	defer file.Close()

	err = commitAux(file, current, "aux-before-nvram-*.img", changes)
	if err != nil {
		return empty, err
	}

	if !ui.Quiet {
		ui.Log.Subf("Migrated NVV3 to CHRP, %s\n", info)
	}

	return info, nil
}

// startupTrial removes explicit recovery requests while preserving the startup volume, bank generations, failure history and other records.
func startupTrial(pair []byte) ([]byte, error) {
	if len(pair) != chrpBankCount*chrpSize {
		return nil, errors.New("invalid CHRP pair size")
	}

	out := bytes.Clone(pair)

	var volume string

	for index := range chrpBankCount {
		bank := out[index*chrpSize : (index+1)*chrpSize]
		// planNVRAM deliberately leaves the second bank uninitialized.
		if index == 1 && len(bytes.Trim(bank, "\x00")) == 0 {
			continue
		}

		info, err := parseCHRP(bank)
		if err != nil {
			return nil, fmt.Errorf("bank %d: %w", index, err)
		}

		if info.volume == "" || (index > 0 && volume != info.volume) {
			return nil, errors.New("banks must select the same startup volume")
		}

		volume = info.volume

		err = removeRecoveryCommand(bank)
		if err != nil {
			return nil, err
		}

		le.PutUint32(bank[16:], adler32.Checksum(bank[20:]))

		check, err := parseCHRP(bank)
		if err != nil || check.volume != volume || check.command != "" || check.reason != info.reason || check.gen != info.gen {
			return nil, errors.New("startup trial verification failed")
		}
	}

	return out, nil
}

func removeRecoveryCommand(bank []byte) error {
	namespaces := [...][]byte{bank[48:systemStart], bank[systemStart+16:]}
	removed := false

	for _, part := range namespaces {
		for len(part) > 0 && part[0] != 0 {
			record, rest, found := bytes.Cut(part, []byte{0})
			if !found {
				return errors.New("unterminated startup record")
			}

			command, found := bytes.CutPrefix(record, []byte("boot-command="))
			if !found {
				part = rest

				continue
			}

			if removed || (string(command) != "recover" && string(command) != "recover-system") {
				return errors.New("ambiguous or unsupported boot-command")
			}

			removed = true
			copied := copy(part, rest)
			clear(part[copied:])
		}

		if len(bytes.Trim(part, "\x00")) != 0 {
			return errors.New("unexpected data after CHRP terminator")
		}
	}

	return nil
}

// Used only for explicit normal startup requests. Clear a restore-time
// recovery request only for a complete group with a nonempty normal policy file.
// This does not write iSC or authenticate a policy. iBoot does the latter.
func selectProvisionedMacOS(dir string, expected bankInfo, state bootGroup) error {
	if !state.matches() || !state.normal || !state.normalFile || volumeGroup(expected.volume) == "" {
		return errors.New("no matching provisioned startup group")
	}

	if expected.command == "" {
		return nil
	}

	original, err := readAux(dir, "aux.img")
	if err != nil {
		return err
	}

	banks := bankPair(original)

	current, err := currentCHRP(banks, false)
	if err != nil {
		return err
	}

	if current.volume != expected.volume || current.gen != expected.gen || current.command != expected.command {
		return errors.New("startup selection changed during inventory")
	}

	next, err := startupTrial(banks)
	if err != nil {
		return err
	}

	file, err := os.OpenFile(filepath.Join(dir, "aux.img"), os.O_RDWR, 0)
	if err != nil {
		return err
	}

	defer file.Close()

	err = commitAux(file, original, "aux-before-first-boot-*.img", []auxChange{{offset: bootBankOffset, data: next}})
	if err == nil {
		ui.Debug("VMApple | recovery command cleared after policy inventory")
	}

	return err
}
