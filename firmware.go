package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"howett.net/plist"

	"github.com/coalaura/mago/internal/host"
)

const (
	graphicsDefault = "1024x768"
	gopFile         = "EFI/BOOT/BOOTX64.EFI"
	configPath      = "EFI/OC/config.plist"
)

type dict = map[string]any

type firmware struct {
	vendor   string
	mode     string
	recovery bool
	pcie     bool
	gpu      sharedGraphics
}

func cpuTerms(count int) []byte {
	var (
		result []byte
		device []byte
	)

	for cpu := 1; cpu <= count; cpu++ {
		uid := []byte{10, byte(cpu)}

		if cpu == 1 {
			uid = []byte{1}
		}

		device = fmt.Appendf(device[:0], "P%03d\x08_HID\x0dACPI0007\x00\x08_UID", cpu)
		device = append(device, uid...)
		device = append(device, "\x14\x09_STA\x00\xa4\x0a\x0f"...)

		cond := append([]byte{0x92, 0x94}, uid...)
		cond = append(cond, "PCNT\x5b\x82"...)
		cond = append(cond, byte(len(device)+1))
		cond = append(cond, device...)

		result = append(result, 160, byte(len(cond)+1))
		result = append(result, cond...)
	}

	return result
}

func processorScope(count int) []byte {
	body := []byte("\\_SB_")

	for cpu := 1; cpu <= count; cpu++ {
		body = append(body, fmt.Sprintf("\x5b\x83\x0bP%03d", cpu)...)
		body = append(body, byte(cpu), 0, 0, 0, 0, 0)
	}

	size := len(body) + 1
	if size < 64 {
		return append([]byte{16, byte(size)}, body...)
	}

	size++

	return append([]byte{16, 64 | byte(size&15), byte(size >> 4)}, body...)
}

// MacPro7,1 expects all twelve physical slots in SMBIOS order. Apple's
// four-DIMM layout uses the first socket of channels A, B, D and E.
func macProMemory(memoryGiB int) dict {
	slots := [...]int{8, 7, 10, 9, 12, 11, 5, 6, 3, 4, 1, 2}
	devices := make([]dict, len(slots))
	sizeMiB := memoryGiB * 1024 / 4
	partNumber := fmt.Sprintf("Virtual-%dMiB", sizeMiB)

	for index, slot := range slots {
		device := dict{
			"BankLocator":   fmt.Sprintf("BANK %d", index),
			"DeviceLocator": fmt.Sprintf("Channel%c-DIMM%d", 'A'+index/2, index%2),
			"Manufacturer":  "NO DIMM",
			"AssetTag":      "",
			"PartNumber":    "",
			"SerialNumber":  "",
			"Size":          0,
			"Speed":         0,
		}

		switch slot {
		case 3, 5, 8, 10:
			device["Manufacturer"] = "mago"
			device["PartNumber"] = partNumber
			device["SerialNumber"] = fmt.Sprintf("MAGO%04d", slot)
			device["Size"] = sizeMiB
			device["Speed"] = 2933
		}

		devices[index] = device
	}

	return dict{
		"Devices":         devices,
		"MaxCapacity":     128 * gib,
		"DataWidth":       64,
		"TotalWidth":      64,
		"ErrorCorrection": 3,    // No guest ECC
		"FormFactor":      9,    // DIMM
		"Type":            26,   // DDR4
		"TypeDetail":      0x80, // Synchronous
	}
}

func firmwareProfile(spec config, settings firmware) ([]byte, error) {
	headless := settings.mode == "headless"

	data := asset("boot/" + configPath)
	if host.Digest(data) != "1505ce3731304f8a1a5c3090ef36ce24467a0268afbd84fb7f9ccb3a450fa3ee" {
		return nil, errors.New("bad OpenCore template")
	}

	var profile dict

	_, err := plist.Unmarshal(data, &profile)
	if err != nil {
		return nil, err
	}

	acpi := profile["ACPI"].(dict)
	patch := acpi["Patch"].([]any)[0].(dict)

	terms := cpuTerms(spec.CPUs)
	scope := processorScope(spec.CPUs)

	patch["Find"] = terms
	patch["Replace"] = append(scope, bytes.Repeat([]byte{0xa3}, len(terms)-len(scope))...)

	platform := profile["PlatformInfo"].(dict)
	platform["Generic"].(dict)["SystemUUID"] = spec.ID
	platform["CustomMemory"] = true
	platform["Memory"] = macProMemory(spec.Memory)

	kernel := profile["Kernel"].(dict)
	emulate := kernel["Emulate"].(dict)
	patches := kernel["Patch"].([]any)

	switch settings.vendor {
	case "AuthenticAMD":
		registers := make([]byte, 16)
		registers[6] = byte(spec.CPUs)

		if spec.CPUs > 1 {
			registers[15] = 16
		}

		emulate["Cpuid1Data"] = registers

		for _, item := range patches {
			entry := item.(dict)
			if strings.Contains(entry["Comment"].(string), "Force cpuid_cores_per_package") {
				entry["Replace"] = little.AppendUint32([]byte{0xba}, uint32(spec.CPUs))
			}
		}

		if headless {
			acpi["Add"] = append(acpi["Add"].([]any), dict{"Comment": "Hyper-V CPU plugin type 2", "Enabled": true, "Path": "HVPLUG.aml"})
		}
	case "GenuineIntel":
		kernel["Patch"] = slices.DeleteFunc(patches, func(item any) bool {
			return item.(dict)["Comment"] != "OVM single-bank RTC"
		})

		kernel["Add"] = slices.DeleteFunc(kernel["Add"].([]any), func(item any) bool {
			return item.(dict)["BundlePath"] == "OvmMce.kext"
		})

		emulate["Cpuid1Mask"] = make([]byte, 16)
		emulate["Cpuid1Data"] = make([]byte, 16)
		emulate["MinKernel"] = ""
		emulate["MaxKernel"] = ""
	default:
		return nil, errors.New("unsupported guest CPU")
	}

	uefi := profile["UEFI"].(dict)

	if headless {
		output := uefi["Output"].(dict)
		output["ProvideConsoleGop"] = false
		output["TextRenderer"] = "SystemText"

		settings := profile["NVRAM"].(dict)["Add"].(dict)["7C436110-AB2A-4BBB-A880-FE41995C9F82"].(dict)
		settings["boot-args"] = settings["boot-args"].(string) + " -hvgfxoff -hvgfxboff -hvkbdoff -hvmouseoff"
	}

	if settings.gpu.enabled {
		settings.gpu.configure(profile, kernel, headless)
	}

	if settings.pcie || settings.gpu.enabled {
		patchMountACPI(acpi)
	}

	if settings.recovery {
		misc := profile["Misc"].(dict)
		misc["Security"].(dict)["ScanPolicy"] = 513
		misc["Boot"].(dict)["HideAuxiliary"] = false
		misc["Boot"].(dict)["Timeout"] = 1
		uefi["APFS"].(dict)["EnableJumpstart"] = false
	}

	return plist.MarshalIndent(profile, plist.XMLFormat, "\t")
}

func efiFiles(spec config, settings firmware) (map[string][]byte, error) {
	bundle, err := bootFiles()
	if err != nil {
		return nil, err
	}

	files := make(map[string][]byte)

	include := func(prefix string) {
		for name, data := range bundle {
			path, ok := strings.CutPrefix(name, prefix)
			if ok {
				files[path] = data
			}
		}
	}

	include("common/")

	if settings.vendor == "" {
		include("probe/")

		return files, nil
	}

	include("boot/")

	headless := settings.mode == "headless"

	files[configPath], err = firmwareProfile(spec, settings)
	if err != nil {
		return nil, err
	}

	if settings.gpu.enabled {
		drivers, err := graphicsFiles()
		if err != nil {
			return nil, err
		}

		for path, data := range drivers {
			files["EFI/OC/Kexts/"+path] = data
		}
	}

	if settings.pcie || settings.gpu.enabled {
		err = restrictHyperVRoot(files)
		if err != nil {
			return nil, err
		}
	}

	if settings.vendor == "AuthenticAMD" {
		include("amd/")

		if headless {
			include("amd-headless/")
		}
	}

	if headless || settings.mode == "vnc" || spec.Resolution == graphicsDefault {
		include("standard/")
	} else {
		include("gop/")

		mode, supported := resolutions[spec.Resolution]
		if !supported {
			return nil, fmt.Errorf("unsupported resolution %q", spec.Resolution)
		}

		data := make([]byte, 8)
		little.PutUint32(data, mode.width)
		little.PutUint32(data[4:], mode.height)

		files["EFI/OVM/MODE.BIN"] = data
	}

	return files, nil
}

func stageEFI(ctx context.Context, directory string, spec config, settings firmware) error {
	files, err := efiFiles(spec, settings)
	if err != nil {
		return err
	}

	if (settings.mode == "native" || settings.mode == "watch") && files["EFI/OVM/MODE.BIN"] != nil {
		err = host.WriteFile(filepath.Join(directory, "ovm-resolution"), []byte(spec.Resolution))
		if err != nil {
			return err
		}
	}

	_, err = volume(ctx, filepath.Join(directory, "probe.img"), "EFI", host.UUID(), 0, files)
	return err
}

func validateProbe(raw []byte, cpus int, headless, pcie bool) (string, error) {
	var capture Capture

	err := capture.decode(raw)
	if err != nil {
		return "", err
	}

	smt := capture.CPUID["0000000b"]
	ext := capture.CPUID["8000001e"]

	if !capture.OpenCoreMarker || capture.EnabledAPICs != cpus || capture.DSDT_Template_SHA256 != muDSDTTemplate || capture.BlockIO == 0 || headless != (capture.GOP == 0) {
		return "", errors.New("unexpected Mu firmware profile")
	}

	err = validatePCI(capture.tables, pcie)
	if err != nil {
		return "", err
	}

	if (smt[2]>>8)&255 != 1 || smt[1]&65535 != 1 || capture.Vendor == "AuthenticAMD" && (ext[1]>>8)&255 != 0 {
		return "", errors.New("guest SMT must be disabled")
	}

	if capture.Candidate != "amd-experimental" && capture.Candidate != "intel" {
		return "", errors.New("guest requires AVX2 and SSE4.2")
	}

	fixed, _ := hex.DecodeString("010c00000000c0fe00000000020a0009090000000d00040601000001")

	for index := range cpus {
		fixed = little.AppendUint32(append(fixed, 0, 8, byte(index+1), byte(index)), 1)
	}

	for _, table := range capture.tables {
		if table.Name == "APIC" && (len(table.Data) < 44 || !bytes.Equal(table.Data[44:], fixed)) {
			return "", errors.New("unexpected LAPIC layout")
		}

		if table.Name == "DSDT" && (len(table.Data) != 123586 || !bytes.HasPrefix(table.Data[0x4cc2:], cpuTerms(cpus))) {
			return "", errors.New("unexpected DSDT CPU declarations")
		}
	}

	return capture.Vendor, nil
}
