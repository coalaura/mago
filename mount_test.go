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

	"github.com/coalaura/mago/internal/host"
)

const (
	tahoeSourceMount = "virtio-fs on ./mago-src (AppleVirtIOFS, nodev, nosuid, read-only)"
	tahoeOutputMount = "virtio-fs on ./mago-out (AppleVirtIOFS, nodev, nosuid)"
	unmountSource    = "./mago-src\n"
	unmountBoth      = "./mago-out\n" + unmountSource
)

type guestMountCase struct {
	name         string
	source       string
	output       string
	wantRollback string
}

type mountAccessCase struct {
	name     string
	denied   string
	wantCode int
}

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
	if !slices.Equal(attachDevices(base, nil, "", ""), base) {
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

	ports := attachPorts(base, len(mounts), "", "")
	if !slices.Equal(ports, want[:8]) {
		t.Fatalf("probe should have empty ports: %q", ports)
	}

	got := attachDevices(base, mounts, "", "")
	if !slices.Equal(got, want) {
		t.Fatalf("unexpected OpenVMM devices: %q", got)
	}
}

// Exercise the bundled shell script without privileges or actual host mounts.
func TestGuestMountScript(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires a POSIX shell and awk")
	}

	tests := []guestMountCase{
		{
			name:   "Tahoe",
			source: tahoeSourceMount,
			output: tahoeOutputMount,
		},
		{
			name:   "generic",
			source: "src on ./mago-src (virtiofs, local, read-only)",
			output: "out on ./mago-out (virtiofs, local)",
		},
		{
			name:         "writable input",
			source:       "virtio-fs on ./mago-src (AppleVirtIOFS, nodev, nosuid)",
			output:       tahoeOutputMount,
			wantRollback: unmountSource,
		},
		{
			name:         "read-only output",
			source:       tahoeSourceMount,
			output:       "virtio-fs on ./mago-out (AppleVirtIOFS, read-only, nodev)",
			wantRollback: unmountBoth,
		},
		{
			name:         "wrong filesystem",
			source:       "virtio-fs on ./mago-src (apfs, read-only)",
			output:       tahoeOutputMount,
			wantRollback: unmountSource,
		},
		{
			name:         "wrong target",
			source:       "virtio-fs on ./mago-src2 (AppleVirtIOFS, read-only)",
			output:       tahoeOutputMount,
			wantRollback: unmountSource,
		},
		{
			name:         "ambiguous target",
			source:       tahoeSourceMount + "\n" + tahoeSourceMount,
			output:       tahoeOutputMount,
			wantRollback: unmountSource,
		},
		{
			name:         "truncated output",
			source:       tahoeSourceMount,
			output:       "virtio-fs on ./mago-out (AppleVirtIOFS, nodev",
			wantRollback: unmountBoth,
		},
		{
			name:         "second mount failed",
			source:       tahoeSourceMount,
			wantRollback: unmountSource,
		},
	}

	stubs := map[string]string{
		"mount_virtiofs": `
case "$*" in
    "-r -u 501 -g 20 mago-src ./mago-src") echo "$SRC" ;;
    "-u 501 -g 20 mago-out ./mago-out") [ -n "$OUT" ] || exit 1; echo "$OUT" ;;
    *) exit 1 ;;
esac >>table`,
		"mount": "cat table",
		// Exercise both macOS removing the mount point and leaving it behind.
		"umount": `echo "$1" >>removed
if [ "$1" = ./mago-src ]; then rmdir "$1"; fi`,
	}

	redirect := strings.NewReplacer("/Volumes/", "./", "/sbin/mount_virtiofs", "./mount_virtiofs", "PATH=/usr/bin", "PATH=.:/usr/bin")
	script := redirect.Replace(string(asset("guest/mount.sh")))

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()

			for name, body := range stubs {
				err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+body+"\n"), 0700)
				if err != nil {
					t.Fatal(err)
				}
			}

			cmd := exec.Command("/bin/sh", "-c", script, "mago", "ro", "mago-src", "rw", "mago-out")
			cmd.Dir = dir
			cmd.Env = []string{"SUDO_UID=501", "SUDO_GID=20", "SRC=" + test.source, "OUT=" + test.output}

			removed := filepath.Join(dir, "removed")
			logs, err := cmd.CombinedOutput()

			if test.wantRollback == "" {
				if err != nil || host.Exists(removed) {
					t.Fatalf("expected both mounts to remain active: %v, %s", err, logs)
				}

				return
			}

			if err == nil || host.Exists(filepath.Join(dir, "mago-src")) || host.Exists(filepath.Join(dir, "mago-out")) || strings.Contains(string(logs), "rmdir:") {
				t.Fatalf("expected a clean rollback: %v, %s", err, logs)
			}

			data, err := os.ReadFile(removed)
			if err != nil || string(data) != test.wantRollback {
				t.Fatalf("unexpected rollback: %q, %v, %s", data, err, logs)
			}
		})
	}
}

func TestGuestMountAccess(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires a POSIX shell")
	}

	// Simulate Tahoe's successful stat but denied readdir on either share.
	list := `#!/bin/sh
echo "$2" >>checked
echo private-name
case "$DENY:$2" in
	src:src|out:out|both:*) echo "ls: $2: Operation not permitted" >&2; exit 1 ;;
	warn:src) echo "ls: $2: Operation not permitted" >&2 ;;
	io:out) echo "ls: $2: Input/output error" >&2; exit 1 ;;
esac
`
	script := strings.ReplaceAll(string(asset("guest/mount-check.sh")), "/bin/ls", "./list")

	tests := []mountAccessCase{
		{name: "both readable", wantCode: 0},
		{name: "source denied", denied: "src", wantCode: 77},
		{name: "output denied", denied: "out", wantCode: 77},
		{name: "both denied", denied: "both", wantCode: 77},
		{name: "denial with successful exit", denied: "warn", wantCode: 77},
		{name: "input/output error", denied: "io", wantCode: 1},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()

			err := os.WriteFile(filepath.Join(dir, "list"), []byte(list), 0700)
			if err != nil {
				t.Fatal(err)
			}

			cmd := exec.Command("/bin/sh", "-c", script, "mago", "src", "out")
			cmd.Dir = dir
			cmd.Env = []string{"DENY=" + test.denied}

			logs, err := cmd.CombinedOutput()

			if cmd.ProcessState == nil {
				t.Fatal(err)
			}

			code := cmd.ProcessState.ExitCode()
			if code != test.wantCode {
				t.Fatalf("exit code %d, want %d: %v, %s", code, test.wantCode, err, logs)
			}

			if strings.Contains(string(logs), "private-name") {
				t.Fatalf("directory entry leaked in logs: %s", logs)
			}

			data, err := os.ReadFile(filepath.Join(dir, "checked"))
			if err != nil || string(data) != "src\nout\n" {
				t.Fatalf("missing checks: %q, %v", data, err)
			}
		})
	}
}
