package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/coalaura/mago/internal/ui"
)

type hardwareProbe func(context.Context, string, bool) (string, error)

type sharedGraphics struct {
	enabled bool
	name    string
}

var (
	// The release build pins the compressed driver set alongside the renderer.
	gpuSHA      string
	gpuDrivers  = [...]string{"Graft", "ReimsGraphics", "RgfxGate"}
	errGuestGPU = errors.New("guest did not register the shared GPU, see openvmm.log")
)

func (gpu sharedGraphics) configure(profile, kernel dict, headless bool) {
	entries := kernel["Add"].([]any)

	for _, driver := range gpuDrivers {
		entries = append(entries, dict{
			"Arch":           "x86_64",
			"BundlePath":     driver + ".kext",
			"Comment":        driver,
			"Enabled":        true,
			"ExecutablePath": "Contents/MacOS/" + driver,
			"PlistPath":      "Contents/Info.plist",
			"MinKernel":      "20.0.0",
			"MaxKernel":      "",
		})
	}

	kernel["Add"] = entries

	if gpu.name != "" {
		setDisplayModel(profile, kernel, gpu.name)
	}

	if !headless {
		// Keep Mu's GOP and synthetic input, avoid a second macOS desktop.
		nvram := profile["NVRAM"].(dict)["Add"].(dict)["7C436110-AB2A-4BBB-A880-FE41995C9F82"].(dict)
		nvram["boot-args"] = strings.TrimSpace(nvram["boot-args"].(string) + " -hvgfxoff -hvgfxboff")
	}
}

func graphicsFiles() (map[string][]byte, error) {
	if len(gpuPacked) == 0 {
		return nil, errors.New("shared graphics not embedded in this build")
	}

	files, err := unpack(gpuPacked, gpuSHA)
	if err != nil {
		return nil, err
	}

	for _, name := range gpuDrivers {
		base := name + ".kext/Contents/"
		if len(files[base+"Info.plist"]) == 0 || len(files[base+"MacOS/"+name]) == 0 {
			return nil, fmt.Errorf("incomplete guest driver %s", name)
		}
	}

	return files, nil
}

func graphicsPolicy(action, mode, requested string, explicit bool) (string, error) {
	switch requested {
	case "off":
		return "off", nil
	case "auto":
		if mode == "vnc" || (!explicit && (mode != "native" || action != "start")) {
			return "off", nil
		}

		return "auto", nil
	case "shared":
		if mode == "vnc" {
			return "", errors.New("--gpu shared requires the native window or headless mode")
		}

		return "shared", nil
	default:
		return "", errors.New("--gpu must be auto, shared or off")
	}
}

// Reims requires the page mapping fix in Linux 7.2. Keep the guard even
// when shared graphics was explicitly requested.
func supportedKernel(release string) bool {
	var (
		major int
		minor int
	)

	fields, err := fmt.Sscanf(release, "%d.%d", &major, &minor)

	return fields == 2 && err == nil && (major > 7 || major == 7 && minor >= 2)
}

func graphicsHost() error {
	if runtime.GOOS == "linux" {
		release, err := os.ReadFile("/proc/sys/kernel/osrelease")
		if err != nil || !supportedKernel(string(release)) {
			return errors.New("using Reims requires Linux 7.2 or newer")
		}
	}

	_, err := graphicsFiles()
	return err
}

// Use the adapter the renderer actually opened. The guest CPU vendor and
// the host's default display adapter can both be unrelated to this device.
func vulkanName(data []byte) string {
	nonPrintable := func(char rune) bool {
		return !unicode.IsPrint(char)
	}

	for line := range bytes.Lines(data) {
		name, ok := bytes.CutPrefix(line, []byte("MAGO-GPU Vulkan "))
		if !ok || !bytes.HasSuffix(name, []byte("\n")) {
			continue
		}

		name = bytes.TrimSuffix(name, []byte("\n"))
		name = bytes.TrimSuffix(name, []byte("\r"))

		if len(name) > 255 || !utf8.Valid(name) {
			continue
		}

		if bytes.IndexFunc(name, nonPrintable) < 0 {
			return string(bytes.TrimSpace(name))
		}
	}

	return ""
}

func gpuLabel(name string) string {
	if name == "" {
		return "Reims, Vulkan"
	}

	return name + " (Reims, Vulkan)"
}

// A rejected device never gets access to the VM disk. Each probe receives
// its own firmware image, log and process, including the fallback attempt.
func chooseGraphics(ctx context.Context, policy, work string, ports int, check func() error, probe hardwareProbe) (string, sharedGraphics, error) {
	if policy == "auto" || policy == "shared" {
		path := filepath.Join(work, "gpu-probe")
		vendor, gpu, err := probeSharedGraphics(ctx, path, ports, check, probe)

		if ctx.Err() != nil {
			return "", sharedGraphics{}, ctx.Err()
		}

		if err == nil {
			ui.Log.Subln("Shared GPU  " + gpuLabel(gpu.name))

			return vendor, gpu, nil
		}

		if policy == "shared" {
			return "", sharedGraphics{}, fmt.Errorf("shared GPU unavailable: %w (use --gpu off for the framebuffer)", err)
		}

		ui.Log.Warnln(fmt.Sprintf("Shared GPU unavailable (%v), using the framebuffer", err))

		ui.Debug("GPU probe logs: %s", path)
	}

	vendor, err := probe(ctx, filepath.Join(work, "probe"), false)
	return vendor, sharedGraphics{}, err
}

func probeSharedGraphics(ctx context.Context, path string, ports int, check func() error, probe hardwareProbe) (string, sharedGraphics, error) {
	if ports >= maxShares {
		return "", sharedGraphics{}, errors.New("no PCIe port left for shared graphics, remove one mount")
	}

	err := check()
	if err != nil {
		return "", sharedGraphics{}, err
	}

	probeCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	vendor, err := probe(probeCtx, path, true)
	cancel()

	if err != nil {
		return "", sharedGraphics{}, err
	}

	data := tailFile(filepath.Join(path, "openvmm.log"), 1<<20)
	if !bytes.Contains(data, []byte("MAGO-GPU device ready")) {
		return "", sharedGraphics{}, errors.New("renderer did not confirm Vulkan readback")
	}

	return vendor, sharedGraphics{enabled: true, name: vulkanName(data)}, nil
}

// WindowServer can start after SSH. Reims reports the bundle decision over
// MMIO when macOS opens the framebuffer. A job must never race that decision.
func waitForGraphics(ctx context.Context, work string) error {
	deadline := time.NewTimer(30 * time.Second)
	defer deadline.Stop()

	tick := time.NewTicker(400 * time.Millisecond)
	defer tick.Stop()

	path := filepath.Join(work, "openvmm.log")

	for {
		data := tailFile(path, 4<<20)

		switch {
		case bytes.Contains(data, []byte("MAGO-GPU guest accelerator registered")):
			return nil
		case bytes.Contains(data, []byte("MAGO-GPU guest bundle status ")):
			return errGuestGPU
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errGuestGPU
		case <-tick.C:
		}
	}
}

// This sentinel is produced only during setup, before mounts or user jobs.
// Never replay a command, interrupt an active desktop or retry an unsafe exit.
func retryFramebuffer(ctx context.Context, policy string, proof evidence, err error) bool {
	return policy == "auto" && ctx.Err() == nil && proof.powerOff && proof.unmounted && errors.Is(err, errGuestGPU)
}

// Reims uses an AMD compatibility name for x86 Metal clients. Keep that
// name in the driver and expose the Vulkan name in System Information.
// Redirect just the Reims PCI property key to "rgmdl" so the accelerator
// doesn't overwrite OpenCore's model. Match both neighboring keys in the
// pinned driver. No instructions, PCI IDs or Metal bundle bytes change.
func setDisplayModel(profile, kernel dict, name string) {
	path := fmt.Sprintf("PciRoot(0x0)/Pci(0x%X,0x0)/Pci(0x0,0x0)", gpuSlot)
	add := profile["DeviceProperties"].(dict)["Add"].(dict)
	add[path] = dict{"model": []byte(name + "\x00")}

	patch := dict{
		"Identifier":  "ai.aneesiqbal.ReimsGraphics",
		"Comment":     "Keep the host GPU model for System Information",
		"Find":        []byte("\x00VRAM,totalMB\x00model\x00class-code\x00"),
		"Replace":     []byte("\x00VRAM,totalMB\x00rgmdl\x00class-code\x00"),
		"Arch":        "x86_64",
		"Enabled":     true,
		"MinKernel":   "20.0.0",
		"MaxKernel":   "",
		"Base":        "",
		"Count":       1,
		"Limit":       0,
		"Skip":        0,
		"Mask":        []byte{},
		"ReplaceMask": []byte{},
	}

	kernel["Patch"] = append(kernel["Patch"].([]any), patch)
}
