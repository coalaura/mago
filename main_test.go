package main

import (
	"bytes"
	"context"
	"debug/pe"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coalaura/mago/internal/host"
)

type vendorCase struct {
	regs [4]uint32
	want string
}

type diskCapacityCase struct {
	flags string
	want  int
}

type cliCase struct {
	command   string
	mode      string
	temporary bool
	fail      bool
}

type installCLICommand struct {
	args  string
	valid bool
}

type arm64SystemCase struct {
	args     []string
	kernel   string
	initrd   string
	firmware string
	restore  string
}

func TestEmbeddedFirmware(t *testing.T) {
	marker := asset("common/EFI/OC/ACPI/OVM.aml")
	if !validTable(Table{Name: "SSDT", Size: len(marker), Data: marker}) {
		t.Fatal("invalid ACPI marker")
	}

	applications := []string{"standard/" + gopFile, "gop/" + gopFile, "probe/EFI/OVM/PROBE.EFI"}

	for _, name := range applications {
		image, err := pe.NewFile(bytes.NewReader(asset(name)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		header, ok := image.OptionalHeader.(*pe.OptionalHeader64)
		if !ok || image.Machine != pe.IMAGE_FILE_MACHINE_AMD64 || header.Subsystem != pe.IMAGE_SUBSYSTEM_EFI_APPLICATION {
			t.Fatalf("expected x64 EFI application: %s", name)
		}
	}

	checksums := map[string]string{
		"MSVM.fd": "cca295e79513a289623c197f12dfd7819ffec089472a94320b05b0e2110761a9",
		"boot/EFI/OC/Kexts/MacHyperVSupportMonterey.kext/Contents/MacOS/MacHyperVSupportMonterey": "52fa54aa832f8005efd4301a773127b4478c742cfd749c99fac9acca4d798997",
	}

	for path, want := range checksums {
		got := host.Digest(asset(path))
		if got != want {
			t.Errorf("%s checksum %s, expected %s", path, got, want)
		}
	}
}

func TestVendorSelection(t *testing.T) {
	tests := map[string]vendorCase{
		"GenuineIntel": {[4]uint32{0, 0x756e6547, 0x6c65746e, 0x49656e69}, "intel"},
		"AuthenticAMD": {[4]uint32{0, 0x68747541, 0x444d4163, 0x69746e65}, "amd-experimental"},
	}

	for vendor, test := range tests {
		var capture Capture

		capture.CPUID = map[string][4]uint32{
			"00000000": test.regs,
			"00000001": {0, 0, 1 << 20, 0},
			"00000007": {0, 1 << 5, 0, 0},
		}

		err := capture.identify()

		if err != nil || capture.Vendor != vendor || capture.Candidate != test.want {
			t.Fatalf("%s: %+v %v", vendor, capture.Report, err)
		}

		delete(capture.CPUID, "00000001")

		if capture.identify() == nil {
			t.Fatal("missing feature leaf accepted")
		}
	}
}

func TestRejectTruncatedProbe(t *testing.T) {
	var capture Capture

	if capture.decode([]byte("OVM-PROBE 1\nGOP 00000002\n")) == nil {
		t.Fatal("incomplete probe accepted")
	}

	_, err := enabledAPICs(append(bytes.Repeat([]byte{0}, 44), 0, 8, 1))
	if err == nil {
		t.Fatal("truncated MADT accepted")
	}
}

func TestProbeChunkOffset(t *testing.T) {
	offsets := []string{"00000000", "00000002", "80000000", "FFFFFFFF"}

	for _, offset := range offsets {
		var capture Capture

		probe := "OVM-PROBE 1\nDSDT 00000024\nAML 00000000 01\nAML " + offset + " 02\n"

		err := capture.decode([]byte(probe))
		if err == nil || !strings.Contains(err.Error(), "out of order DSDT") {
			t.Errorf("unexpected result for offset %s: %v", offset, err)
		}
	}
}

func TestCreateDiskCapacity(t *testing.T) {
	tests := []diskCapacityCase{
		{"", 64},
		{"--disk 32", 32},
		{"--disk 128", 128},
		{"--disk 1024", 1024},
		{"--disk 0", 0},
		{"--disk 31", 0},
		{"--disk 1025", 0},
	}

	for _, test := range tests {
		var spec config

		args := strings.Fields("mago create tahoe --accept-license " + test.flags)

		err := cliRun(args, func(_ context.Context, opts options) error {
			spec = newMachine(opts).initialConfig()

			return spec.validate()
		})

		if test.want == 0 {
			if err == nil {
				t.Errorf("accepted %s", test.flags)
			}
		} else if err != nil || spec.Disk != test.want {
			t.Errorf("create %q: got %d GiB, %v, want %d GiB", test.flags, spec.Disk, err, test.want)
		}
	}
}

func TestCLI(t *testing.T) {
	tests := []cliCase{
		{"start tahoe", "native", false, false},
		{"start tahoe --headless --temporary", "headless", true, false},
		{"start --temporary tahoe --vnc", "vnc", true, false},
		{"run tahoe --cpus 6 -- sh -c exit", "headless", true, false},
		{"run tahoe --script build.sh", "headless", true, false},
		{"create tahoe --accept-license --xcode-clt", "windowless", false, false},
		{"create tahoe --accept-license --watch --resolution 1920x1080", "watch", false, false},
		{"start tahoe --watch", "", false, true},
		{"provision tahoe --xcode-clt", "headless", false, false},
		{"password tahoe", "native", false, false},
		{"password tahoe extra", "", false, true},
		{"start tahoe --vnc --headless", "", false, true},
		{"run tahoe", "", false, true},
		{"run tahoe --script build.sh -- cmd", "", false, true},
		{"create tahoe", "", false, true},
		{"stop tahoe --timeout 0", "", false, true},
	}

	for _, test := range tests {
		t.Run(test.command, func(t *testing.T) {
			var parsed options

			err := cliRun(strings.Fields("mago "+test.command), func(_ context.Context, opts options) error {
				parsed = opts

				return nil
			})

			if test.fail {
				if err == nil {
					t.Fatal("invalid command accepted")
				}

				return
			}

			if err != nil || parsed.mode != test.mode || parsed.temporary != test.temporary || filepath.Base(parsed.dir) != "tahoe" {
				t.Fatalf("unexpected command: %+v %v", parsed, err)
			}
		})
	}
}

func TestARMInstallCLI(t *testing.T) {
	tests := []installCLICommand{
		{"--restore apple --install --accept-license --watch", true},
		{"--restore apple --install", false},
		{"--restore apple --accept-license", false},
		{"--install --accept-license", false},
		{"--firmware apple --watch", false},
		{"--restore apple --install --accept-license --bench 5", false},
	}

	for _, test := range tests {
		t.Run(test.args, func(t *testing.T) {
			var got options

			err := cliRun(strings.Fields("mago arm64 "+test.args), func(_ context.Context, opts options) error {
				got = opts

				return nil
			})

			if test.valid != (err == nil) {
				t.Fatalf("parsed %+v: %v", got, err)
			}

			if test.valid && (!got.install || !got.license || got.mode != "watch" || got.restore != "apple") {
				t.Fatalf("wrong install flags: %+v", got)
			}
		})
	}
}

func TestARM64BenchCLI(t *testing.T) {
	tests := map[string]int{
		"arm64 --bench 1000000":                     1_000_000,
		"arm64 --kernel Image --bench 10":           0,
		"arm64 --initrd initrd":                     0,
		"arm64 --kernel=":                           0,
		"arm64 --kernel Image --initrd=":            0,
		"arm64 --bench 1":                           1,
		"arm64 --bench 100000000":                   100_000_000,
		"arm64 --bench 0":                           0,
		"arm64 --bench -1":                          0,
		"arm64 --bench 100000001":                   0,
		"arm64 --restore=":                          0,
		"arm64 --restore apple --firmware apple":    0,
		"arm64 --restore apple --kernel Image":      0,
		"arm64 --restore apple --initrd init.cpio":  0,
		"arm64 --restore apple --bench 1":           0,
		"arm64 --firmware=":                         0,
		"arm64 --firmware apple --bench 1":          0,
		"arm64 --firmware apple --kernel Image":     0,
		"arm64 --firmware apple --initrd init.cpio": 0,
		"arm64 tahoe":                               0,
		"arm64 -- ./image":                          0,
		"start tahoe --bench 1":                     0,
	}

	for command, want := range tests {
		t.Run(command, func(t *testing.T) {
			var parsed options

			err := cliRun(strings.Fields("mago "+command), func(_ context.Context, opts options) error {
				parsed = opts

				return nil
			})

			if want == 0 {
				if err == nil || parsed.action != "" {
					t.Fatalf("invalid command accepted: %+v", parsed)
				}

				return
			}

			if err != nil || parsed.action != "arm64" || parsed.dir != "" || parsed.iterations != want {
				t.Fatalf("unexpected benchmark: %+v %v", parsed, err)
			}
		})
	}
}

func TestARM64SystemCLI(t *testing.T) {
	tests := []arm64SystemCase{
		{args: []string{"mago", "arm64"}},
		{args: []string{"mago", "arm64", "--restore", "apple"}, restore: "apple"},
		{args: []string{"mago", "arm64", "--restore", "my Mac.ipsw"}, restore: "my Mac.ipsw"},
		{args: []string{"mago", "arm64", "--firmware", "apple"}, firmware: "apple"},
		{args: []string{"mago", "arm64", "--firmware", "my ROM.bin"}, firmware: "my ROM.bin"},
		{args: []string{"mago", "arm64", "--kernel", "Image"}, kernel: "Image"},
		{args: []string{"mago", "arm64", "--kernel", "my Image", "--initrd", "init.cpio"}, kernel: "my Image", initrd: "init.cpio"},
	}

	for _, test := range tests {
		t.Run(strings.Join(test.args, " "), func(t *testing.T) {
			var parsed options

			err := cliRun(test.args, func(_ context.Context, opts options) error {
				parsed = opts

				return nil
			})

			if err != nil || parsed.action != "arm64" || parsed.iterations != 0 || parsed.dir != "" {
				t.Fatalf("unexpected command: %+v %v", parsed, err)
			}

			if parsed.kernel != test.kernel || parsed.initrd != test.initrd || parsed.firmware != test.firmware || parsed.restore != test.restore {
				t.Fatalf("unexpected boot options: %+v", parsed)
			}
		})
	}
}

func TestARM64BootCLI(t *testing.T) {
	name := "install-0011223344556677"
	boot := "--boot " + name

	invalid := []string{
		"--boot=",
		"--repair-boot",
		"--repair-boot-only",
		boot + " --input",
		boot + " --restore-local-policy",
		boot + " --wall-clock --inspect-preboot",
		boot + " --repair-boot-only --wall-clock",
		boot + " --repair-boot-only --network",
		boot + " --repair-boot-only --inspect-preboot",
		boot + " --repair-boot-only --repair-boot",
		boot + " --repair-boot-only --nvram-from x",
		boot + " --repair-boot-only --try-macos",
		boot + " --repair-boot-only --install",
		"--inspect-isc",
		boot + " --restore-log x",
		boot + " --inspect-preboot --restore-log=",
		boot + " --inspect-preboot --try-macos",
		"--nvram-from a",
		"--network",
		"--capture-dir a",
		"--boot-timeout 5m",
		"--try-macos",
		boot + " --try-macos --inspect-isc",
		boot + " --try-macos --repair-boot",
		boot + " --try-macos --nvram-from a",
		boot + " --inspect-isc --network",
		boot + " --inspect-isc --capture-dir a",
		boot + " --boot-timeout -1s",
		boot + " --capture-dir=",
		boot + " --inspect-isc --repair-boot",
		boot + " --inspect-isc --firmware installed",
		boot + " --nvram-from=",
		boot + " --nvram-from a --repair-boot",
		"--firmware installed",
		boot + " --restore apple",
		"--install --accept-license " + boot,
		boot + " --watch --inspect-isc",
		boot + " --watch --repair-boot-only",
		boot + " --firmware=",
		boot + " --bench 5",
	}

	var parsed options

	run := func(_ context.Context, opts options) error {
		parsed = opts

		return nil
	}

	err := cliRun(strings.Fields("mago arm64 "+boot), run)
	if err != nil || parsed.boot != name || parsed.restore != "" || parsed.install {
		t.Fatalf("boot options: %+v %v", parsed, err)
	}

	err = cliRun([]string{"mago", "arm64", "--boot", name, "--inspect-isc", "--nvram-from", "aux-before-boot-1.img"}, run)
	if err != nil || !parsed.inspectISC || parsed.nvramFrom != "aux-before-boot-1.img" {
		t.Fatal(parsed, err)
	}

	err = cliRun([]string{"mago", "arm64", "--boot", name, "--inspect-preboot", "--restore-log", "original restore.log"}, run)
	if err != nil || !parsed.inspectISC || parsed.restoreLog != "original restore.log" {
		t.Fatal(parsed, err)
	}

	err = cliRun([]string{"mago", "-v", "arm64", "--restore", "apple", "--install", "--accept-license", "--restore-local-policy", "--wall-clock", "--watch", "--input", "--capture-dir", "frames", "--network", "--boot-timeout", "15m"}, run)
	if err != nil || parsed.timeout != 15*time.Minute || !parsed.input || !parsed.wallClock || !parsed.restorePolicy || !parsed.install || !parsed.network || parsed.captureDir != "frames" || parsed.boot != "" {
		t.Fatal(parsed, err)
	}

	timeouts := map[string]time.Duration{"0": 0, "45m": 45 * time.Minute}

	for value, want := range timeouts {
		err = cliRun([]string{"mago", "arm64", "--boot", name, "--capture-dir", "my captures", "--network", "--watch", "--try-macos", "--boot-timeout", value}, run)
		if err != nil || parsed.timeout != want || parsed.mode != "watch" || !parsed.tryMacOS || !parsed.network || parsed.captureDir != "my captures" {
			t.Fatal(parsed, err)
		}
	}

	err = cliRun([]string{"mago", "arm64", "--boot", name, "--repair-boot-only"}, run)
	if err != nil || parsed.boot != name || !parsed.repairOnly || parsed.repairBoot || parsed.install {
		t.Fatal(parsed, err)
	}

	err = cliRun([]string{"mago", "arm64", "--boot", name, "--repair-boot"}, run)
	if err != nil || parsed.boot != name || !parsed.repairBoot || parsed.install {
		t.Fatalf("repair options: %+v %v", parsed, err)
	}

	err = cliRun([]string{"mago", "arm64", "--boot", name, "--firmware", "new ROM.bin"}, run)
	if err != nil || parsed.boot != name || parsed.firmware != "new ROM.bin" || parsed.install {
		t.Fatalf("boot ROM override: %+v %v", parsed, err)
	}

	err = cliRun([]string{"mago", "arm64", "--boot", name, "--firmware", "installed"}, run)
	if err != nil || parsed.boot != name || parsed.firmware != "installed" || parsed.install {
		t.Fatalf("installed firmware choice: %+v %v", parsed, err)
	}

	for _, args := range invalid {
		err = cliRun(strings.Fields("mago arm64 "+args), run)
		if err == nil {
			t.Fatalf("accepted %q", args)
		}
	}
}

func TestProvisioningModes(t *testing.T) {
	boot := "--boot install-0011223344556677 "

	valid := []string{"--check-network", boot + "--pvg --pvg-hz 12", "--check-vulkan", "--diagnose-provisioning --runtime-log sample", boot + "--diagnose-provisioning --runtime-log sample --restore-log install", boot + "--provision-session --tcp-mode compat --shutdown-grace 60s --verify-provisioning", boot + "--network --tcp-mode standard", boot + "--probe-recovery --network --tcp-mode wire --power-hold 1s", boot + "--network --tcp-mode software", boot + "--probe-recovery --network --pvg --tcp-mode minimal", boot + "--probe-recovery --network --pvg --tcp-mode offload", boot + "--probe-recovery --network --pvg --tcp-mode split", boot + "--provision-session --tcp-mode wire", "--diagnose-provisioning --restore-log sample", boot + "--diagnose-provisioning", boot + "--diagnose-provisioning --restore-log sample", boot + "--provision-session --boot-timeout 45m --capture-dir frames", boot + "--resume-macos --network --watch --input"}

	for _, args := range valid {
		called := false

		err := cliRun(strings.Fields("mago arm64 "+args), func(_ context.Context, o options) error {
			called = true

			if o.diagnoseProvisioning != strings.Contains(args, "--diagnose-provisioning") || o.provisionSession != strings.Contains(args, "--provision-session") || o.resumeMacOS != strings.Contains(args, "--resume-macos") {
				t.Errorf("mode mismatch for %s", args)
			}

			return nil
		})

		if err != nil || !called {
			t.Errorf("rejected %s: %v", args, err)
		}
	}

	invalid := []string{"--check-network --check-vulkan", "--check-network --network", boot + "--check-network", boot + "--pvg-hz 15", boot + "--pvg --pvg-hz 0", boot + "--pvg --pvg-hz 121", boot + "--check-vulkan", "--check-vulkan --network", boot + "--runtime-log disk", "--probe-recovery", boot + "--probe-recovery --try-macos", boot + "--probe-recovery --provision-session", boot + "--probe-recovery --repair-boot", boot + "--power-hold 99ms", boot + "--shutdown-grace 1s --power-hold 1s", boot + "--diagnose-provisioning --runtime-log sample --provision-session", boot + "--verify-provisioning", boot + "--network --tcp-mode bogus", boot + "--tcp-mode compat", boot + "--shutdown-grace 0s", boot + "--shutdown-grace 6m", boot + "--diagnose-provisioning --shutdown-grace 15s", "--diagnose-provisioning", "--resume-macos", "--provision-session", boot + "--diagnose-provisioning --network", boot + "--diagnose-provisioning --repair-boot", boot + "--diagnose-provisioning --provision-session", boot + "--provision-session --resume-macos", boot + "--provision-session --network=false", boot + "--resume-macos --try-macos", boot + "--resume-macos --restore-log sample", boot + "--resume-macos --firmware installed"}

	for _, args := range invalid {
		err := cliRun(strings.Fields("mago arm64 "+args), func(_ context.Context, _ options) error {
			t.Fatalf("executed invalid mode %s", args)

			return nil
		})

		if err == nil {
			t.Errorf("accepted %s", args)
		}
	}
}
