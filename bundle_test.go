package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/coalaura/mago/internal/host"
)

func TestBundleValidation(t *testing.T) {
	_, err := unpack(packed, "bad checksum")
	if err == nil {
		t.Fatal("accepted incorrect bundle checksum")
	}

	invalidPaths := [][]string{{"../outside"}, {"bad\\name"}, {"duplicate", "duplicate"}}

	for _, names := range invalidPaths {
		var buf bytes.Buffer

		writer := zip.NewWriter(&buf)

		for _, name := range names {
			entry, err := writer.Create(name)
			if err != nil {
				t.Fatal(err)
			}

			_, err = entry.Write([]byte("payload"))
			if err != nil {
				t.Fatal(err)
			}
		}

		err = writer.Close()
		if err != nil {
			t.Fatal(err)
		}

		_, err = unpack(buf.Bytes(), host.Digest(buf.Bytes()))
		if err == nil {
			t.Errorf("accepted invalid paths %v", names)
		}
	}
}

func TestBootLayout(t *testing.T) {
	spec := testConfig()

	vendors := []string{"", "AuthenticAMD", "GenuineIntel"}
	modes := []string{"headless", "native", "windowless", "watch", "vnc"}
	resolutions := []string{graphicsDefault, "1920x1080"}
	drivers := []string{"OpenHfsPlus", "OpenRuntime"}
	kexts := []string{"Lilu", "VirtualSMC", "MacHyperVSupportMonterey"}

	for _, vendor := range vendors {
		for _, mode := range modes {
			for _, size := range resolutions {
				spec.Resolution = size

				files, err := efiFiles(spec, firmware{vendor: vendor, mode: mode, recovery: mode == "windowless"})
				if err != nil {
					t.Fatal(err)
				}

				for path, data := range files {
					if !strings.HasPrefix(path, "EFI/") || len(data) == 0 {
						t.Fatalf("invalid EFI entry %s", path)
					}
				}

				check := func(path string, want bool) {
					t.Helper()

					if (files[path] != nil) != want {
						t.Fatalf("%s %s %s: %s presence, want %t", vendor, mode, size, path, want)
					}
				}

				check(configPath, true)
				check("EFI/OC/OpenCore.efi", true)
				check("EFI/OC/ACPI/OVM.aml", true)
				check("EFI/OVM/PROBE.EFI", vendor == "")
				check("EFI/OC/ACPI/HVPLUG.aml", vendor == "AuthenticAMD" && mode == "headless")
				check("EFI/OC/Kexts/OvmMce.kext/Contents/Info.plist", vendor == "AuthenticAMD")

				for _, name := range drivers {
					check("EFI/OC/Drivers/"+name+".efi", vendor != "")
				}

				for _, name := range kexts {
					base := "EFI/OC/Kexts/" + name + ".kext/Contents/"
					check(base+"Info.plist", vendor != "")
					check(base+"MacOS/"+name, vendor != "")
				}

				loader := "standard/"

				if vendor == "" {
					loader = "probe/"
				} else if (mode == "native" || mode == "windowless" || mode == "watch") && size != graphicsDefault {
					loader = "gop/"
				}

				check("EFI/OVM/MODE.BIN", loader == "gop/")

				if !bytes.Equal(files[gopFile], asset(loader+gopFile)) {
					t.Fatalf("wrong loader for %s %s %s", vendor, mode, size)
				}

				data := files["EFI/OVM/MODE.BIN"]
				if data != nil {
					if len(data) != 8 || binary.LittleEndian.Uint32(data) != 1920 || binary.LittleEndian.Uint32(data[4:]) != 1080 {
						t.Fatalf("unexpected mode %x", data)
					}
				}
			}
		}
	}
}
