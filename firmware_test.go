package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"howett.net/plist"

	"github.com/coalaura/mago/internal/host"
)

func testConfig() config {
	return config{Version: 1, OS: "tahoe", CPUs: 6, Disk: 128, Memory: 12, Resolution: "1920x1080", User: "mago", ID: host.UUID(), Guard: host.UUID()}
}

func TestFirmwareProfiles(t *testing.T) {
	vendors := []string{"AuthenticAMD", "GenuineIntel"}
	headlessModes := []bool{false, true}
	cpuCounts := []int{1, 2, 6, 12, 16, 32}

	for _, vendor := range vendors {
		for _, headless := range headlessModes {
			for _, cpus := range cpuCounts {
				spec := testConfig()
				spec.CPUs = cpus

				settings := firmware{vendor: vendor, mode: "native"}

				if headless {
					settings.mode = "headless"
				}

				data, err := firmwareProfile(spec, settings)
				if err != nil {
					t.Fatal(err)
				}

				var profile dict

				_, err = plist.Unmarshal(data, &profile)
				if err != nil {
					t.Fatal(err)
				}

				patch := profile["ACPI"].(dict)["Patch"].([]any)[0].(dict)
				if len(patch["Find"].([]byte)) != len(patch["Replace"].([]byte)) || !bytes.Equal(patch["Find"].([]byte), cpuTerms(cpus)) {
					t.Fatal("DSDT patch mismatch")
				}

				if bytes.Contains(data, []byte("HVPLUG.aml")) != (headless && vendor == "AuthenticAMD") {
					t.Fatal("wrong CPU plugin")
				}

				if bytes.Contains(data, []byte("OvmMce.kext")) != (vendor == "AuthenticAMD") {
					t.Fatal("wrong MCE profile")
				}
			}
		}
	}
}

func TestMacProMemory(t *testing.T) {
	// Socket order is independent of RAM size, including a one-boot override.
	sizesGiB := []int{8, 12, 13, 64, 128}
	settings := firmware{vendor: "AuthenticAMD", mode: "native"}

	for _, memoryGiB := range sizesGiB {
		vm := machine{memory: memoryGiB}
		spec := vm.overrides(testConfig())

		data, err := firmwareProfile(spec, settings)
		if err != nil {
			t.Fatal(err)
		}

		var profile dict

		_, err = plist.Unmarshal(data, &profile)
		if err != nil {
			t.Fatal(err)
		}

		platform := profile["PlatformInfo"].(dict)
		devices := platform["Memory"].(dict)["Devices"].([]any)

		if platform["CustomMemory"] != true || len(devices) != 12 {
			t.Fatal("expected twelve custom Mac Pro sockets")
		}

		var totalMiB uint64

		for index, item := range devices {
			device := item.(dict)
			sizeMiB := device["Size"].(uint64)
			totalMiB += sizeMiB

			switch index {
			case 0, 2, 6, 8: // Physical slots 8, 10, 5, 3
				if sizeMiB != uint64(memoryGiB)*256 || device["Manufacturer"] != "mago" {
					t.Fatalf("%d GiB: incorrect module at index %d", memoryGiB, index)
				}
			default:
				if sizeMiB != 0 || device["Manufacturer"] != "NO DIMM" {
					t.Fatalf("%d GiB: expected empty socket at index %d", memoryGiB, index)
				}
			}
		}

		if totalMiB != uint64(memoryGiB)*1024 {
			t.Fatalf("%d GiB: reported %d MiB", memoryGiB, totalMiB)
		}
	}
}

func TestFirmwareAssets(t *testing.T) {
	spec := testConfig()

	modes := []string{"probe", "windowless", "headless", "native", "vnc"}

	for _, mode := range modes {
		work := t.TempDir()
		vendor := "AuthenticAMD"

		if mode == "probe" {
			vendor = ""
		}

		err := stageEFI(t.Context(), work, spec, firmware{vendor: vendor, mode: mode, recovery: mode == "windowless"})
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
	}
}

func TestGuardAndReceipt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "target.img")
	id := host.UUID()
	content := map[string][]byte{"STATUS.BIN": bytes.Repeat([]byte{7}, 512), "SomeLongDirectory/file.data": []byte("file")}

	offset, err := volume(t.Context(), path, "MAGONEW", id, 32*gib, content)
	if err != nil {
		t.Fatal(err)
	}

	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}

	defer file.Close()

	value, err := storeID(file, id)
	if value != "" || err != nil {
		t.Fatalf("bad GPT guard %s %v", value, err)
	}

	_, err = storeID(file, host.UUID())
	if err == nil {
		t.Fatal("incorrect guard accepted")
	}

	data, err := readAt(file, offset, 512)
	if err != nil || !bytes.Equal(data, content["STATUS.BIN"]) {
		t.Fatal("receipt mismatch")
	}

	_, err = file.WriteAt([]byte{0}, 1024)
	if err != nil {
		t.Fatal(err)
	}

	_, err = storeID(file, id)
	if err == nil {
		t.Fatal("damaged partition checksum accepted")
	}
}

func TestHFSAlignment(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "recovery")
	if err != nil {
		t.Fatal(err)
	}

	defer file.Close()

	data := make([]byte, 16<<20+1024)

	header := data[1024:1536]
	copy(header, "H+\x00\x04")
	binary.BigEndian.PutUint32(header[40:], 4096)
	binary.BigEndian.PutUint32(header[44:], 4096)
	binary.BigEndian.PutUint64(header[112:], 512)
	binary.BigEndian.PutUint32(header[128:], 1)
	binary.BigEndian.PutUint32(header[132:], 1)

	copy(data[len(data)-1024:], header)

	_, err = file.WriteAt(data, partitionStart)
	if err != nil {
		t.Fatal(err)
	}

	_, err = alignVolume(file, int64(len(data)))
	if err == nil {
		t.Fatal("free tail block accepted")
	}

	_, err = file.WriteAt([]byte{1}, partitionStart+4096+511)
	if err != nil {
		t.Fatal(err)
	}

	size, err := alignVolume(file, int64(len(data)))
	if err != nil || size != 16<<20 {
		t.Fatalf("align: %d %v", size, err)
	}
}

func TestGuestLayout(t *testing.T) {
	raw := []byte("OVM-GOP applied 1920x1080\ninitialize_screen: b=F8000000, w=00000780, h=00000438, r=00001E00, d=00000001\nAdding framebuffer memory 0xF8000000 length 0x7E9000 to PCI bridge\n")

	good, _ := displayMode(raw, "1920x1080")
	if !good {
		t.Fatal("confirmed boot rejected")
	}

	good, _ = displayMode(bytes.ReplaceAll(raw, []byte("0x7E9000"), []byte("0x1000")), "1920x1080")
	if good {
		t.Fatal("invalid bridge size accepted")
	}
}

func TestBootOptions(t *testing.T) {
	temporaryModes := []bool{false, true}

	for _, temporary := range temporaryModes {
		args := attach(bootArguments("MSVM.fd", testConfig(), "windowless", 0), "disk.img", temporary, 0, "recovery")

		line := strings.Join(args, " ")
		if strings.Contains(line, "--vnc") || strings.Contains(line, "--ovm-window ") || !strings.Contains(line, "--ovm-windowless") || strings.Contains(line, "hostfwd") {
			t.Fatalf("unexpected installer devices %s", line)
		}

		if strings.Contains(line, "memdiff:file:disk.img") != temporary {
			t.Fatal("wrong disk disposition")
		}
	}
}

func TestResolutionTable(t *testing.T) {
	spec := testConfig()
	settings := firmware{vendor: "AuthenticAMD", mode: "native"}

	for name, mode := range resolutions {
		spec.Resolution = name

		err := spec.validate()
		if err != nil {
			t.Fatalf("validate %s: %v", name, err)
		}

		dimensions := fmt.Sprintf("%dx%d", mode.width, mode.height)
		if dimensions != name {
			t.Fatalf("%s has dimensions %s", name, dimensions)
		}

		files, err := efiFiles(spec, settings)
		if err != nil {
			t.Fatalf("encode %s: %v", name, err)
		}

		data := files["EFI/OVM/MODE.BIN"]

		if name == graphicsDefault {
			if data != nil {
				t.Fatal("unexpected override for firmware default")
			}

			continue
		}

		if len(data) != 8 || little.Uint32(data) != mode.width || little.Uint32(data[4:]) != mode.height {
			t.Fatalf("%s encoded as %x", name, data)
		}
	}

	invalid := []string{"", "-1x720", "1280x", "4294967296x768", "1920x1081"}

	for _, name := range invalid {
		spec.Resolution = name

		if spec.validate() == nil {
			t.Errorf("accepted %q", name)
		}

		_, err := efiFiles(spec, settings)
		if err == nil {
			t.Errorf("encoded %q", name)
		}

		applied, failed := displayMode(nil, name)
		if applied || !failed {
			t.Errorf("did not reject %q", name)
		}
	}
}
