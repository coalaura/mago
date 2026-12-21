package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"howett.net/plist"
)

type panicCase struct {
	header string
	want   string
}

func TestMountPCIProbe(t *testing.T) {
	// Relevant fields from OpenVMM's MCFG and PCIe SSDT, after decoding.
	mcfg := Table{Name: "MCFG", Data: make([]byte, 60)}
	little.PutUint64(mcfg.Data[44:], 0xde000000)
	mcfg.Data[54] = 32
	mcfg.Data[55] = 63

	root := Table{Name: "SSDT", Data: make([]byte, 36)}
	copy(root.Data[16:], "SSDT01")
	root.Data = append(root.Data, "PCI0\x08_HID\x0c\x41\xd0\x0a\x08"...)
	root.Data = append(root.Data, "VMOD\x08_HID\x0c\x41\xd0\x0c\x02"...)

	err := validatePCI([]Table{mcfg, root}, true)
	if err != nil {
		t.Fatal(err)
	}

	err = validatePCI(nil, false)
	if err != nil {
		t.Fatal(err)
	}

	if validatePCI([]Table{mcfg}, false) == nil {
		t.Fatal("accepted MCFG without shares")
	}

	invalidTables := [][]Table{
		{root},
		{mcfg},
		{root, root, mcfg},
		{root, mcfg, mcfg},
		{root, {Name: "MCFG"}},
	}

	for _, tables := range invalidTables {
		if validatePCI(tables, true) == nil {
			t.Fatal("accepted missing, short or duplicate PCIe tables")
		}
	}

	offsets := []int{44, 48, 52, 54, 55}

	for _, offset := range offsets {
		mcfg.Data[offset] ^= 1

		if validatePCI([]Table{mcfg, root}, true) == nil {
			t.Fatalf("accepted incorrect MCFG byte %d", offset)
		}

		mcfg.Data[offset] ^= 1
	}

	root.Data[len(root.Data)-1] ^= 1

	if validatePCI([]Table{mcfg, root}, true) == nil {
		t.Fatal("accepted a different VMOD device")
	}
}

func TestMountFirmwareScope(t *testing.T) {
	vendors := []string{"AuthenticAMD", "GenuineIntel"}
	modes := []string{"headless", "native"}
	renames := [][2]string{{"VMOD", "MECM"}, {"PCI0", "PC00"}}

	for _, vendor := range vendors {
		for _, mode := range modes {
			settings := firmware{vendor: vendor, mode: mode, shares: true}
			spec := testConfig()

			files, err := efiFiles(spec, settings)
			if err != nil {
				t.Fatal(err)
			}

			var (
				info    dict
				profile dict
			)

			_, err = plist.Unmarshal(files[hyperVInfo], &info)
			if err != nil {
				t.Fatal(err)
			}

			personalities := info["IOKitPersonalities"].(dict)
			if personalities["HyperVPCIRootGen1"] != nil || personalities["HyperVPCIRootGen2"].(dict)["IONameMatch"] != "VMOD" {
				t.Fatal("expected the Gen2 root only")
			}

			_, err = plist.Unmarshal(files[configPath], &profile)
			if err != nil {
				t.Fatal(err)
			}

			patches := profile["ACPI"].(dict)["Patch"].([]any)
			if len(patches) != 3 || string(patches[0].(dict)["TableSignature"].([]byte)) != "DSDT" {
				t.Fatal("missing DSDT or PCIe patches")
			}

			for index, pair := range renames {
				patch := patches[index+1].(dict)
				find := patch["Find"].([]byte)
				replace := patch["Replace"].([]byte)

				if string(patch["OemTableId"].([]byte)) != "SSDT01\x00\x00" || string(patch["TableSignature"].([]byte)) != "SSDT" {
					t.Fatal("unexpected PCIe rename scope")
				}

				if string(find[:4]) != pair[0] || string(replace[:4]) != pair[1] || !bytes.Equal(find[4:], replace[4:]) {
					t.Fatal("unexpected PCIe rename")
				}
			}

			settings.shares = false

			normal, err := efiFiles(spec, settings)
			if err != nil {
				t.Fatal(err)
			}

			if !bytes.Equal(normal[hyperVInfo], asset("boot/"+hyperVInfo)) || bytes.Contains(normal[configPath], []byte("VirtioFS")) {
				t.Fatal("mount changes leaked into a normal boot")
			}
		}
	}
}

func TestRendezvousPanic(t *testing.T) {
	vm := &machine{work: t.TempDir()}
	session := monitor{vm: vm, spec: testConfig(), phase: "ready"}
	path := filepath.Join(vm.work, "serial.log")

	cases := []panicCase{
		{"panic(cpu 2 caller 0xffffff80166e1590): mp_rv_action() exit: 5 of 6 responses, start: 0x1961dbc57, cur: 0x78eeaf8d0f @mp.c:925", "guest kernel panic reported by CPU 2: rendezvous timeout at exit (5 of 6 responses)"},
		{"panic(cpu 3 caller 0x123): mp_rv_action() entry: 10 of 12 responses", "guest kernel panic reported by CPU 3: rendezvous timeout at entry (10 of 12 responses)"},
		{"panic(cpu 1 caller 0xffff): unknown\x1b[31m", "guest kernel panic"},
	}

	for _, test := range cases {
		err := os.WriteFile(path, []byte(test.header+"\n"), 0600)
		if err != nil {
			t.Fatal(err)
		}

		_, err = session.final(nil)
		if err == nil || err.Error() != test.want {
			t.Fatalf("got %v, want %s", err, test.want)
		}
	}
}
