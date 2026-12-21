package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const (
	// Keep the original exact match for previously qualified captures.
	knownDSDT = "c277d3fdce7591af613de0107fb01df06fe26935513b33c7a3ec1ccbce68b485"
	// SHA-256 of the entire on-disk DSDT in both MSVM v26.0.62 x64 images.
	muDSDTTemplate = "8ac639f4b8ebe1d28afc2f8b30e33f38a0c9e9937289adc4a866ce028d5f18c6"
	muDSDTSize     = 123586
)

type Report struct {
	Vendor, Candidate    string
	Family, Model        uint32
	AVX2, SSE42          bool
	TSC_Hz, APIC_Hz      uint64
	GOP, BlockIO         uint32
	DSDT_SHA256          string
	DSDT_Template_SHA256 string `json:",omitempty"`
	KnownLayout          bool
	OpenCoreMarker       bool
	EnabledAPICs         int `json:",omitempty"`
	Tables               []string
	CPUID                map[string][4]uint32
}

type Table struct {
	Name string
	Size int
	Data []byte
}

type Capture struct {
	Report
	tables []Table
}

var ansi = regexp.MustCompile("\x1b" + `\[[0-?]*[ -/]*[@-~]`)

func (capture *Capture) decode(data []byte) error {
	if len(data) > 16<<20 || bytes.Count(data, []byte("OVM-PROBE 1")) != 1 {
		return fmt.Errorf("expected one probe transcript under 16 MiB")
	}

	_, raw, _ := bytes.Cut(data, []byte("OVM-PROBE 1"))
	if bytes.IndexByte(raw, 27) >= 0 {
		raw = ansi.ReplaceAll(raw, nil)
	}

	capture.CPUID = make(map[string][4]uint32)

	fields := make(map[string]uint32)
	scan := bufio.NewScanner(bytes.NewReader(raw))
	complete := false

	for scan.Scan() {
		tokens := strings.Fields(scan.Text())
		if len(tokens) == 0 {
			continue
		}

		switch tokens[0] {
		case "OVM-END":
			if len(tokens) != 2 || tokens[1] != "00000000" {
				return fmt.Errorf("probe error %s", scan.Text())
			}

			complete = true
		case "CPUID":
			if len(tokens) != 6 {
				return fmt.Errorf("malformed CPUID")
			}

			_, parseErr := word(tokens[1])
			if parseErr != nil {
				return parseErr
			}

			var regs [4]uint32

			for index := range regs {
				value, err := word(tokens[index+2])
				if err != nil {
					return err
				}

				regs[index] = value
			}

			_, known := capture.CPUID[tokens[1]]
			if known {
				return fmt.Errorf("duplicate CPUID")
			}

			capture.CPUID[tokens[1]] = regs
		case "DSDT", "ACPI":
			if (tokens[0] == "ACPI" && len(tokens) != 3) || (tokens[0] == "DSDT" && len(tokens) != 2) {
				return fmt.Errorf("bad table header")
			}

			name := tokens[len(tokens)-2]
			if len(name) != 4 || strings.Trim(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") != "" {
				return fmt.Errorf("invalid signature")
			}

			size, err := word(tokens[len(tokens)-1])
			if err != nil || size < 36 || size > 1<<20 {
				return fmt.Errorf("invalid length")
			}

			capture.tables = append(capture.tables, Table{Name: name, Size: int(size)})
			capture.Tables = append(capture.Tables, name)
		case "AML", "AUX":
			if len(tokens) != 3 || len(capture.tables) == 0 {
				return fmt.Errorf("unexpected chunk")
			}

			table := &capture.tables[len(capture.tables)-1]
			offset, err := word(tokens[1])

			if err != nil || uint64(offset) != uint64(len(table.Data)) || (tokens[0] == "AML") != (table.Name == "DSDT") {
				return fmt.Errorf("out of order %s", table.Name)
			}

			chunk, err := hex.DecodeString(tokens[2])
			if err != nil || len(chunk) > 24 || len(table.Data)+len(chunk) > table.Size {
				return fmt.Errorf("bad chunk")
			}

			table.Data = append(table.Data, chunk...)
		case "BLOCK_IO", "GOP", "TSC_HI", "TSC_LO", "APIC_HI", "APIC_LO":
			if len(tokens) != 2 {
				return fmt.Errorf("bad register")
			}

			value, err := word(tokens[1])
			if err != nil {
				return err
			}

			fields[tokens[0]] = value
		}

		if complete {
			break
		}
	}

	err := scan.Err()
	if err != nil {
		return err
	}

	if !complete {
		return fmt.Errorf("incomplete EFI log")
	}

	for _, table := range capture.tables {
		if len(table.Data) == 0 && table.Name != "DSDT" {
			continue
		} // original probe only dumped DSDT

		if !validTable(table) {
			return fmt.Errorf("invalid %s checksum or length", table.Name)
		}

		if table.Name == "SSDT" && bytes.Equal(table.Data, asset("common/EFI/OC/ACPI/OVM.aml")) {
			if capture.OpenCoreMarker {
				return fmt.Errorf("duplicate OpenCore marker")
			}

			capture.OpenCoreMarker = true
		}

		switch table.Name {
		case "DSDT":
			if capture.DSDT_SHA256 != "" {
				return fmt.Errorf("duplicate DSDT")
			}

			capture.DSDT_SHA256 = fmt.Sprintf("%x", sha256.Sum256(table.Data))
			capture.DSDT_Template_SHA256 = muTemplateDigest(table.Data)
			capture.KnownLayout = capture.DSDT_SHA256 == knownDSDT || capture.DSDT_Template_SHA256 == muDSDTTemplate
		case "APIC":
			count, err := enabledAPICs(table.Data)
			if err != nil {
				return err
			}

			capture.EnabledAPICs = count
		}
	}

	if capture.DSDT_SHA256 == "" {
		return fmt.Errorf("missing DSDT")
	}

	capture.BlockIO = fields["BLOCK_IO"]
	capture.GOP = fields["GOP"]
	capture.TSC_Hz = uint64(fields["TSC_HI"])<<32 | uint64(fields["TSC_LO"])
	capture.APIC_Hz = uint64(fields["APIC_HI"])<<32 | uint64(fields["APIC_LO"])

	return capture.identify()
}

func (capture *Capture) identify() error {
	requiredLeaves := []string{"00000000", "00000001", "00000007"}

	for _, key := range requiredLeaves {
		_, ok := capture.CPUID[key]
		if !ok {
			return fmt.Errorf("missing CPUID %s", key)
		}
	}

	registers := capture.CPUID["00000000"]

	// CPUID returns the vendor string in EBX, EDX, ECX order.
	var vendor [12]byte

	binary.LittleEndian.PutUint32(vendor[:], registers[1])
	binary.LittleEndian.PutUint32(vendor[4:], registers[3])
	binary.LittleEndian.PutUint32(vendor[8:], registers[2])

	capture.Vendor = string(vendor[:])

	leaf1 := capture.CPUID["00000001"]
	signature := leaf1[0]

	base := signature >> 8 & 15
	capture.Family = base

	capture.Model = signature >> 4 & 15

	if base == 15 {
		capture.Family += signature >> 20 & 255
	}

	if base == 6 || base == 15 {
		capture.Model |= (signature >> 16 & 15) << 4
	}

	capture.SSE42 = leaf1[2]&(1<<20) != 0
	capture.AVX2 = capture.CPUID["00000007"][1]&(1<<5) != 0
	capture.Candidate = "unclassified"

	if capture.AVX2 && capture.SSE42 {
		switch capture.Vendor {
		case "AuthenticAMD":
			capture.Candidate = "amd-experimental"
		case "GenuineIntel":
			capture.Candidate = "intel"
		}
	}

	return nil
}

func validTable(table Table) bool {
	data := table.Data
	if len(data) < 36 || len(data) != table.Size || string(data[:4]) != table.Name || int(binary.LittleEndian.Uint32(data[4:])) != len(data) {
		return false
	}

	var sum byte

	for _, value := range data {
		sum += value
	}

	return sum == 0
}

// Mu AcpiPlatformDxe/Dsdt.c fills in the 32-bit physical address of the
// BIOS OperationRegion at boot. Only call this after validating the live
// checksum. Reconstruct the firmware template for comparison only, keeping
// the original table and its raw digest intact.
func muTemplateDigest(data []byte) string {
	if len(data) != muDSDTSize || string(data[36:44]) != "\x5b\x80BIOS\x00\x0c" {
		return ""
	}

	addr := binary.LittleEndian.Uint32(data[44:48])
	if addr == 0 || addr%4096 != 0 {
		return ""
	}

	var prefix [48]byte

	copy(prefix[:], data)
	prefix[9] = 0x23 // original checksum for this exact template
	binary.LittleEndian.PutUint32(prefix[44:], 0xffffff00)

	hash := sha256.New()
	hash.Write(prefix[:])
	hash.Write(data[len(prefix):])

	return fmt.Sprintf("%x", hash.Sum(nil))
}

func enabledAPICs(data []byte) (int, error) {
	if len(data) < 44 {
		return 0, fmt.Errorf("short MADT")
	}

	count := 0

	for start := 44; start < len(data); {
		if start+2 > len(data) {
			return 0, fmt.Errorf("short MADT entry")
		}

		size := int(data[start+1])
		if size < 2 || start+size > len(data) {
			return 0, fmt.Errorf("bad MADT length")
		}

		offset := 0

		switch data[start] {
		case 0:
			offset = 4
		case 9:
			offset = 8
		}

		if offset != 0 {
			if size < offset+4 {
				return 0, fmt.Errorf("short processor entry")
			}

			if binary.LittleEndian.Uint32(data[start+offset:])&1 != 0 {
				count++
			}
		}

		start += size
	}

	return count, nil
}

func word(field string) (uint32, error) {
	if len(field) != 8 {
		return 0, fmt.Errorf("invalid field %q", field)
	}

	value, err := strconv.ParseUint(field, 16, 32)
	return uint32(value), err
}
