package main

import (
	"bytes"
	"errors"
	"fmt"

	"howett.net/plist"
)

const (
	mountBus        = 32 // HyperVPCIRoot uses bus 0 and assigns synthetic child buses from 16.
	maxShares       = 31
	highestECAMBase = (1 << 32) - (mountBus+maxShares+1)*(1<<20)
	pciTableID      = "SSDT01\x00\x00"
	hyperVInfo      = "EFI/OC/Kexts/MacHyperVSupportMonterey.kext/Contents/Info.plist"
)

type mountDevice struct {
	name  string
	alias string
	hid   string
}

// OpenVMM's PCIe SSDT names its ECAM reservation VMOD, which also matches
// MacHyperVSupport's Gen2 root. Its graphics bridge treats PCI0 as Gen1.
// Match the AML name followed by the specific _HID. Leave Mu's DSDT alone.
var mountDevices = []mountDevice{
	{"VMOD", "MECM", "\x08_HID\x0c\x41\xd0\x0c\x02"}, // PNP0C02
	{"PCI0", "PC00", "\x08_HID\x0c\x41\xd0\x0a\x08"}, // PNP0A08
}

func patchMountACPI(acpi dict) {
	patches := acpi["Patch"].([]any)

	for _, device := range mountDevices {
		patches = append(patches, dict{
			"Comment":        "VirtioFS " + device.name + " to " + device.alias,
			"Enabled":        true,
			"TableSignature": []byte("SSDT"),
			"OemTableId":     []byte(pciTableID),
			"TableLength":    0,
			"Base":           "",
			"BaseSkip":       0,
			"Skip":           0,
			"Count":          1,
			"Limit":          0,
			"Find":           []byte(device.name + device.hid),
			"Mask":           []byte{},
			"Replace":        []byte(device.alias + device.hid),
			"ReplaceMask":    []byte{},
		})
	}

	acpi["Patch"] = patches
}

// The PCIe root advertises PNP0A03 as a compatible ID. Leave it to Apple's
// PCI driver. Only Mu's VMOD should bind the synthetic Hyper-V root.
func restrictHyperVRoot(files map[string][]byte) error {
	var info dict

	_, err := plist.Unmarshal(files[hyperVInfo], &info)
	if err != nil {
		return fmt.Errorf("read Hyper-V personalities: %w", err)
	}

	personalities, _ := info["IOKitPersonalities"].(dict)

	gen1, _ := personalities["HyperVPCIRootGen1"].(dict)
	gen2, _ := personalities["HyperVPCIRootGen2"].(dict)

	if gen1["IONameMatch"] != "PNP0A03" || gen2["IONameMatch"] != "VMOD" {
		return errors.New("unexpected Hyper-V PCI root personalities")
	}

	delete(personalities, "HyperVPCIRootGen1")

	data, err := plist.MarshalIndent(info, plist.XMLFormat, "\t")
	if err != nil {
		return err
	}

	files[hyperVInfo] = data

	return nil
}

// Capture.decode checks each supplied table's length and checksum. Match
// exactly one MCFG allocation and the two scoped renames before guest boot.
func validatePCI(tables []Table, shares bool) error {
	var (
		mcfg bool
		root bool
	)

	for _, table := range tables {
		data := table.Data

		switch table.Name {
		case "MCFG":
			if !shares || mcfg || len(data) != 60 {
				return errors.New("unexpected PCIe configuration table")
			}

			// A 36-byte header, 8 reserved bytes and one 16-byte allocation.
			// The base describes bus zero, even when the first bus is nonzero.
			base := little.Uint64(data[44:52])

			validBase := base != 0 && base%(1<<20) == 0 && base <= highestECAMBase
			if !validBase || little.Uint16(data[52:54]) != 0 || data[54] != mountBus || data[55] != mountBus+maxShares {
				return errors.New("unexpected VirtioFS PCIe bus range or ECAM address")
			}

			mcfg = true
		case "SSDT":
			if !shares || len(data) < 36 || string(data[16:24]) != pciTableID || !bytes.Contains(data[36:], []byte("PCI0")) {
				continue
			}

			if root {
				return errors.New("multiple VirtioFS PCIe root tables")
			}

			for _, device := range mountDevices {
				if bytes.Count(data[36:], []byte(device.name+device.hid)) != 1 || bytes.Contains(data[36:], []byte(device.alias)) {
					return fmt.Errorf("unexpected PCIe SSDT device %s", device.name)
				}
			}

			root = true
		}
	}

	if shares && (!mcfg || !root) {
		return errors.New("missing VirtioFS PCIe configuration or root table")
	}

	return nil
}
