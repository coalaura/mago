package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestMountCLI(t *testing.T) {
	actions := []string{"start", "run"}

	want := []mount{
		{Name: "src", Path: `C:\my project\src`},
		{Name: "data", Path: "./a=b"},
		{Name: "out", Path: "./output", Writable: true},
	}

	for _, action := range actions {
		args := []string{"mago", action, "tahoe", "--mount", `src=C:\my project\src`, "--mount-rw", "out=./output", "--mount", "data=./a=b", "--password-stdin"}

		if action == "run" {
			args = append(args, "--source", "checkout", "--", "build", "--mount")
		}

		var got options

		err := cliRun(args, func(_ context.Context, opts options) error {
			got = opts

			return nil
		})

		if err != nil || !slices.Equal(got.mounts, want) || !got.stdin || got.temporary != (action == "run") {
			t.Fatalf("%s: %+v, %v", action, got, err)
		}

		if action == "run" && (got.source != "checkout" || !slices.Equal(got.args, []string{"build", "--mount"})) {
			t.Fatalf("job changed: %+v", got)
		}
	}

	// Commas are OpenVMM option separators. The CLI must never turn one
	// invalid path into two shares, even when both halves look like NAME=DIR.
	err := cliRun([]string{"mago", "start", "--mount", "src=a,b=z"}, func(_ context.Context, opts options) error {
		if len(opts.mounts) != 1 || opts.mounts[0].Path != "a,b=z" {
			t.Fatal("CLI split a host path")
		}

		return nil
	})

	if err != nil {
		t.Fatal(err)
	}

	invalidSpecs := []string{"", "=.", "a=", "data", "a/b=.", ".=.", "a'=.", "-a=.", "a b=.", "A=.", "x$=.", strings.Repeat("x", 25) + "=."}

	for _, spec := range invalidSpecs {
		_, err := parseMounts([]string{spec}, nil)
		if err == nil {
			t.Errorf("accepted %q", spec)
		}
	}

	_, err = parseMounts([]string{"src=a"}, []string{"src=b"})
	if err == nil {
		t.Error("accepted duplicate mount name across modes")
	}
}

func TestMountDirectories(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)

	directories := []string{"vm", "media", "src/sub", "out", "a,b=z", "private/.mago", "other/keys"}

	for _, name := range directories {
		err := os.MkdirAll(name, 0700)
		if err != nil {
			t.Fatal(err)
		}
	}

	writeFixture(t, "file", nil)
	writeFixture(t, "other/mago.json", nil)

	vm := newMachine(options{dir: filepath.Join(root, "vm")})
	vm.cache = "media"
	vm.password = "unused"

	volumeRoot := filepath.VolumeName(root) + string(os.PathSeparator)
	invalidPaths := []string{"missing", "file", "vm", "media", ".", "src/sub", "src", "private", "private/.mago", "other/keys", "a,b=z", volumeRoot}

	for _, path := range invalidPaths {
		vm.mounts = []mount{{Name: "src", Path: "src"}, {Name: "out", Path: path, Writable: true}}

		err := vm.prepareMounts()
		if err == nil {
			t.Errorf("accepted %q", path)
		}
	}

	err := os.Symlink(filepath.Join(root, "vm"), "alias")
	if err == nil {
		vm.mounts = []mount{{Name: "link", Path: "alias"}}

		err = vm.prepareMounts()
		if err == nil {
			t.Fatal("accepted symlink into VM")
		}
	}

	vm.mounts = []mount{{Name: "src", Path: "src"}, {Name: "out", Path: "out", Writable: true}}

	err = vm.prepareMounts()
	if err != nil || !filepath.IsAbs(vm.mounts[0].Path) {
		t.Fatalf("expected absolute directory: %v, %v", vm.mounts, err)
	}
}

func TestVirtioFSDevices(t *testing.T) {
	base := []string{"--single-process"}
	if !slices.Equal(attachMounts(base, nil), base) {
		t.Fatal("added PCIe devices to a normal boot")
	}

	mounts := []mount{
		{Name: "src", Path: `C:\my project`},
		{Name: "out", Path: "/out", Writable: true},
	}

	want := []string{
		"--single-process",
		"--pcie-root-complex",
		"mago,start_bus=32,end_bus=63",
		"--pcie-ecam-below-4gb",
		"--pcie-root-port",
		"mago:fs0,addr=1",
		"--pcie-root-port",
		"mago:fs1,addr=2",
		"--virtio-fs",
		`pcie_port=fs0:mago-src,C:\my project,uid=501,gid=20,ro`,
		"--virtio-fs",
		"pcie_port=fs1:mago-out,/out,uid=501,gid=20",
	}

	ports := attachMountPorts(base, len(mounts))
	if !slices.Equal(ports, want[:8]) {
		t.Fatalf("probe should have empty ports: %q", ports)
	}

	got := attachMounts(base, mounts)
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected OpenVMM devices: %q", got)
	}
}

// Exercise the bundled shell script without privileges or actual host mounts.
func TestGuestMountScript(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires a POSIX shell and awk")
	}

	dir := t.TempDir()

	stubs := map[string]string{
		"mount_virtiofs": `
case "$*" in
    "-r -u 501 -g 20 mago-src ./mago-src") echo "src on ./mago-src (virtiofs, local, read-only)" ;;
    "-u 501 -g 20 mago-out ./mago-out") echo "out on ./mago-out (virtiofs, local)" ;;
    *) exit 1 ;;
esac >>table`,
		"mount":  "cat table",
		"umount": `echo "$1" >>removed`,
	}

	for name, body := range stubs {
		err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0700)
		if err != nil {
			t.Fatal(err)
		}
	}

	script := strings.NewReplacer("/Volumes/", "./", "/sbin/mount_virtiofs", "./mount_virtiofs", "PATH=/usr/bin", "PATH=.:/usr/bin").Replace(string(asset("guest/mount.sh")))

	run := func(mode string) error {
		cmd := exec.Command("/bin/sh", "-c", script, "mago", "ro", "mago-src", mode, "mago-out")
		cmd.Dir = dir
		cmd.Env = []string{"SUDO_UID=501", "SUDO_GID=20"}

		return cmd.Run()
	}

	if run("ro") == nil || exists(filepath.Join(dir, "mago-src")) || exists(filepath.Join(dir, "mago-out")) {
		t.Fatal("failed second mount did not roll back")
	}

	data, err := os.ReadFile(filepath.Join(dir, "removed"))
	if err != nil || string(data) != "./mago-src\n" {
		t.Fatalf("unexpected rollback: %q, %v", data, err)
	}

	err = run("rw")
	if err != nil {
		t.Fatal(err)
	}
}
