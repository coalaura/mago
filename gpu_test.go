package main

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"howett.net/plist"
)

const (
	testGPUModel = "NVIDIA GeForce RTX 5090"
	testGPUPath  = "PciRoot(0x0)/Pci(0x1F,0x0)/Pci(0x0,0x0)"
)

type gpuFlagCase struct {
	command string
	want    string
}

type gpuProbeCase struct {
	policy  string
	problem string
	calls   []bool
	shared  bool
	failed  bool
}

func TestGPUFlags(t *testing.T) {
	cases := []gpuFlagCase{
		{command: "start tahoe", want: "auto"},
		{command: "start tahoe --gpu shared --temporary", want: "shared"},
		{command: "start tahoe --headless", want: "off"},
		{command: "start tahoe --headless --gpu auto", want: "auto"},
		{command: "start tahoe --vnc", want: "off"},
		{command: "start tahoe --vnc --gpu shared"},
		{command: "start tahoe --gpu rtx"},
		{command: "run tahoe -- true", want: "off"},
		{command: "run tahoe --gpu shared -- true", want: "shared"},
		{command: "run tahoe --gpu auto -- true", want: "auto"},
		{command: "run tahoe --gpu off -- true", want: "off"},
		{command: "create tahoe --gpu shared --accept-license"},
	}

	for _, test := range cases {
		t.Run(test.command, func(t *testing.T) {
			var got string

			err := cliRun(strings.Fields("mago "+test.command), func(_ context.Context, opts options) error {
				got = opts.gpu

				return nil
			})

			if (err == nil) != (test.want != "") || got != test.want {
				t.Fatalf("got %q, %v, want %q", got, err, test.want)
			}
		})
	}
}

func TestGPUProbe(t *testing.T) {
	cases := []gpuProbeCase{
		{policy: "auto", calls: []bool{true}, shared: true},
		{policy: "off", calls: []bool{false}},
		{policy: "auto", problem: "missing", calls: []bool{false}},
		{policy: "auto", problem: "no renderer", calls: []bool{true, false}},
		{policy: "auto", problem: "exit", calls: []bool{true, false}},
		{policy: "auto", problem: "cancel", calls: []bool{true}, failed: true},
		{policy: "shared", problem: "exit", calls: []bool{true}, failed: true},
		{policy: "shared", problem: "missing", failed: true},
		{policy: "shared", problem: "no renderer", calls: []bool{true}, failed: true},
		{policy: "shared", calls: []bool{true}, shared: true},
	}

	for _, test := range cases {
		t.Run(test.policy+" "+test.problem, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			calls := make([]bool, 0, len(test.calls))

			check := func() error {
				if test.problem == "missing" {
					return errors.New("no Vulkan")
				}

				return nil
			}

			probe := func(_ context.Context, path string, shared bool) (string, error) {
				calls = append(calls, shared)

				err := os.Mkdir(path, 0700)
				if err != nil {
					t.Fatal(err)
				}

				if shared {
					switch test.problem {
					case "exit":
						return "", errors.New("probe crashed")
					case "cancel":
						cancel()
					case "no renderer":
						return "AuthenticAMD", nil
					}

					writeFixture(t, filepath.Join(path, "openvmm.log"), []byte("MAGO-GPU Vulkan "+testGPUModel+"\r\nMAGO-GPU device ready\n"))
				}

				return "AuthenticAMD", nil
			}

			vendor, gpu, err := chooseGraphics(ctx, test.policy, t.TempDir(), 0, check, probe)
			want := sharedGraphics{}

			if test.shared {
				want = sharedGraphics{enabled: true, name: testGPUModel}
			}

			if !slices.Equal(calls, test.calls) {
				t.Fatalf("probe order=%v, want %v", calls, test.calls)
			}

			if (err != nil) != test.failed || gpu != want || err == nil && vendor != "AuthenticAMD" {
				t.Fatalf("vendor=%s gpu=%+v err=%v probe order=%v", vendor, gpu, err, calls)
			}
		})
	}
}

func TestVulkanName(t *testing.T) {
	names := []string{testGPUModel, "AMD Radeon 780M Graphics", "Intel(R) Arc(TM) A770 Graphics", "Mesa & <test>"}

	for _, name := range names {
		raw := []byte("trace\nMAGO-GPU Vulkan " + name + "\nMAGO-GPU device ready\n")
		if vulkanName(raw) != name {
			t.Errorf("lost host name %q", name)
		}
	}

	invalid := []string{
		"MAGO-GPU Vulkan missing newline",
		"other MAGO-GPU Vulkan no\n",
		"MAGO-GPU Vulkan \x1b[2J\n",
		"MAGO-GPU Vulkan bad\x00name\n",
		"MAGO-GPU Vulkan \xff\n",
		"MAGO-GPU Vulkan " + strings.Repeat("x", 256) + "\n",
	}

	for _, data := range invalid {
		if vulkanName([]byte(data)) != "" {
			t.Errorf("accepted invalid adapter name in %q", data)
		}
	}
}

func TestGPUDriverSet(t *testing.T) {
	// Go-only CI has no native dependencies. The release builder runs this
	// test a second time with the exact archive going into the executable.
	if len(gpuPacked) == 0 {
		saved := gpuPacked

		defer func() {
			gpuPacked = saved
		}()

		gpuPacked = testGPUArchive(t)
	}

	vendors := []string{"AuthenticAMD", "GenuineIntel"}
	modes := []string{"native", "headless"}

	for _, vendor := range vendors {
		for _, mode := range modes {
			settings := firmware{vendor: vendor, mode: mode, gpu: sharedGraphics{enabled: true, name: testGPUModel}}

			files, err := efiFiles(testConfig(), settings)
			if err != nil {
				t.Fatal(err)
			}

			checkGPUProfile(t, files)

			err = stageEFI(t.Context(), t.TempDir(), testConfig(), settings)
			if err != nil {
				t.Fatal(err)
			}

			settings.gpu.name = ""

			noName, err := firmwareProfile(testConfig(), settings)
			if err != nil || bytes.Contains(noName, []byte(testGPUPath)) || bytes.Contains(noName, []byte("Keep the host GPU model")) {
				t.Fatal("unnamed device must keep the original Reims properties", err)
			}

			settings.gpu = sharedGraphics{}

			normal, err := efiFiles(testConfig(), settings)
			if err != nil || bytes.Contains(normal[configPath], []byte("ReimsGraphics")) || bytes.Contains(normal[configPath], []byte(testGPUPath)) {
				t.Fatal("drivers leaked into framebuffer boot", err)
			}
		}
	}
}

func TestGPUDevices(t *testing.T) {
	shares := []mount{
		{Name: "src", Path: "a"},
		{Name: "out", Path: "b", Writable: true},
	}

	ports := attachPorts(nil, len(shares), "1920x1080", "")
	args := attachDevices(nil, shares, "1920x1080", "")

	if !slices.Equal(ports, args[:len(ports)]) || strings.Count(strings.Join(args, " "), "--pcie-root-complex") != 1 {
		t.Fatal(args)
	}

	required := []string{"mago:gpu,addr=31", "--ovm-gpu", "mago:fs1,addr=2"}

	for _, arg := range required {
		if !slices.Contains(ports, arg) {
			t.Fatalf("missing %q in %v", arg, ports)
		}
	}
}

func TestSupportedKernel(t *testing.T) {
	if supportedKernel("6.18.0") || supportedKernel("7.1.99") || supportedKernel("unknown") {
		t.Fatal("accepted an unsupported Linux kernel")
	}

	if !supportedKernel("7.2.0-generic") || !supportedKernel("8.0") {
		t.Fatal("rejected a supported Linux kernel")
	}
}

func TestGuestGraphics(t *testing.T) {
	work := t.TempDir()
	path := filepath.Join(work, "openvmm.log")
	writeFixture(t, path, []byte("MAGO-GPU guest accelerator registered\n"))

	err := waitForGraphics(t.Context(), work)
	if err != nil {
		t.Fatal(err)
	}

	writeFixture(t, path, []byte("MAGO-GPU guest bundle status 0x00000003\n"))

	err = waitForGraphics(t.Context(), work)
	clean := evidence{powerOff: true, unmounted: true}

	if !retryFramebuffer(t.Context(), "auto", clean, err) || retryFramebuffer(t.Context(), "shared", clean, err) {
		t.Fatal("only automatic graphics selection should retry")
	}

	if retryFramebuffer(t.Context(), "auto", evidence{}, err) || retryFramebuffer(t.Context(), "auto", clean, exitCode(37)) {
		t.Fatal("retry requires a clean shutdown after GPU setup failure")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if retryFramebuffer(ctx, "auto", clean, err) {
		t.Fatal("retried after cancellation")
	}
}

func testGPUArchive(t *testing.T) []byte {
	t.Helper()

	data, err := os.ReadFile("assets/gpu.zip")
	if err == nil {
		return data
	}

	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}

	var fixture bytes.Buffer

	archive := zip.NewWriter(&fixture)

	for _, name := range gpuDrivers {
		paths := []string{"Info.plist", "MacOS/" + name}

		for _, path := range paths {
			entry, err := archive.Create(name + ".kext/Contents/" + path)
			if err != nil {
				t.Fatal(err)
			}

			_, err = entry.Write([]byte("test"))
			if err != nil {
				t.Fatal(err)
			}
		}
	}

	err = archive.Close()
	if err != nil {
		t.Fatal(err)
	}

	return fixture.Bytes()
}

func checkGPUProfile(t *testing.T, files map[string][]byte) {
	t.Helper()

	var profile dict

	_, err := plist.Unmarshal(files[configPath], &profile)
	if err != nil {
		t.Fatal(err)
	}

	properties := profile["DeviceProperties"].(dict)["Add"].(dict)
	if len(properties) != 1 || string(properties[testGPUPath].(dict)["model"].([]byte)) != testGPUModel+"\x00" {
		t.Fatalf("unexpected display model: %v", properties)
	}

	kernel := profile["Kernel"].(dict)
	patches := kernel["Patch"].([]any)
	patch := patches[len(patches)-1].(dict)
	find := patch["Find"].([]byte)

	replace := patch["Replace"].([]byte)
	want := bytes.Replace(find, []byte("model"), []byte("rgmdl"), 1)

	if patch["Identifier"] != "ai.aneesiqbal.ReimsGraphics" || !bytes.Equal(want, replace) {
		t.Fatal("patch should change only the Reims model key")
	}

	binary := files["EFI/OC/Kexts/ReimsGraphics.kext/Contents/MacOS/ReimsGraphics"]
	if !bytes.Equal(binary, []byte("test")) && (bytes.Count(binary, find) != 1 || bytes.Contains(binary, replace)) {
		t.Fatal("Reims model key changed, review the device property override")
	}

	entries := kernel["Add"].([]any)
	drivers := entries[len(entries)-len(gpuDrivers):]
	keys := []string{"ExecutablePath", "PlistPath"}

	for index, driver := range gpuDrivers {
		item := drivers[index].(dict)
		if item["BundlePath"] != driver+".kext" || item["Enabled"] != true {
			t.Fatal(item)
		}

		for _, key := range keys {
			if files["EFI/OC/Kexts/"+driver+".kext/"+item[key].(string)] == nil {
				t.Fatal(driver, key)
			}
		}
	}
}
