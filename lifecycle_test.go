package main

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/coalaura/mago/internal/host"
)

type sshExitStatus struct {
	Status uint32
}

func writeFixture(t *testing.T, name string, data []byte) {
	t.Helper()

	err := os.MkdirAll(filepath.Dir(name), 0700)
	if err != nil {
		t.Fatal(err)
	}

	err = host.WriteFile(name, data)
	if err != nil {
		t.Fatal(err)
	}
}

func TestDirectoryLease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "machine with spaces")
	vm := newMachine(options{dir: path, action: "create", license: true})

	err := host.SecureDir(vm.private)
	if err != nil {
		t.Fatal(err)
	}

	lease, err := host.Lock(vm.lease)
	if err != nil {
		t.Fatal(err)
	}

	defer lease.Close()

	_, err = host.Lock(vm.lease)
	if !errors.Is(err, host.ErrBusy) {
		t.Fatalf("concurrent lock: %v", err)
	}

	err = vm.initialize(legacyInstaller)
	if err != nil {
		t.Fatal(err)
	}

	err = vm.load()
	if err != nil {
		t.Fatal(err)
	}

	password, err := vm.adminPassword()
	if err != nil || len(password) != 24 {
		t.Fatal("password round trip failed")
	}

	vm.cpus = 8
	if vm.load() == nil {
		t.Fatal("different settings accepted on resume")
	}

	vm.action = "start"
	err = vm.load()

	if err != nil || vm.spec.CPUs != 8 {
		t.Fatal("start override failed")
	}

	vm.cpus = 0
	err = vm.load()

	if err != nil || vm.spec.CPUs != 4 {
		t.Fatal("start override persisted")
	}

	vm.live = active{ID: host.RandomHex(12), Action: "start", Temporary: true, Mounts: []mount{{Name: "src", Path: t.TempDir()}}}

	err = vm.publish()
	if err != nil {
		t.Fatal(err)
	}

	got, err := vm.current()
	if err != nil || got == nil || !reflect.DeepEqual(*got, vm.live) {
		t.Fatalf("live state: %+v %v", got, err)
	}

	lease.Close()

	got, err = vm.current()
	if err != nil || got != nil {
		t.Fatal("stale live state accepted")
	}
}

func TestPasswordCommand(t *testing.T) {
	vm := newMachine(options{dir: t.TempDir(), action: "create", license: true})

	err := host.SecureDir(vm.private)
	if err != nil {
		t.Fatal(err)
	}

	vm.password = host.RandomHex(12)

	err = vm.initialize(legacyInstaller)
	if err != nil {
		t.Fatal(err)
	}

	// Run through the CLI, including loading a fresh machine from disk.
	// Keep any captured credentials out of test failure messages.
	check := func(want string, success bool) {
		t.Helper()

		file, err := os.CreateTemp(t.TempDir(), "output")
		if err != nil {
			t.Fatal(err)
		}

		saved := os.Stdout
		os.Stdout = file

		defer func() {
			os.Stdout = saved
		}()

		commandErr := cliRun([]string{"mago", "password", vm.dir}, execute)

		err = file.Close()
		if err != nil {
			t.Fatal(err)
		}

		output, err := os.ReadFile(file.Name())
		if err != nil || (commandErr == nil) != success || string(output) != want {
			t.Fatal("unexpected password command result")
		}
	}

	check(vm.password+"\n", true)

	if host.Exists(vm.lease) {
		t.Fatal("password command created a lease")
	}

	lease, err := host.Lock(vm.lease)
	if err != nil {
		t.Fatal(err)
	}

	defer lease.Close()

	check(vm.password+"\n", true)

	writeFixture(t, vm.secret, []byte("damaged"))

	check("", false)

	err = os.Remove(vm.secret)
	if err != nil {
		t.Fatal(err)
	}

	check("", false)
}

func TestCheckpoints(t *testing.T) {
	state := checkpoint{Phase: "recovery"}

	sequence := []evidence{
		{reset: true, marker: "INSTALLER"},
		{reset: true},
		{reset: true},
		{reset: true, lastInstaller: true},
		{powerOff: true, marker: "CONFIGURED"},
		{powerOff: true, unmounted: true, hardware: true, display: true, verified: true},
		{powerOff: true, unmounted: true, hardware: true, display: true, verified: true},
	}

	for _, step := range sequence {
		before := state
		err := state.advance(evidence{})

		if err == nil || state != before {
			t.Fatal("accepted incomplete boot", before)
		}

		err = state.advance(step)
		if err != nil {
			t.Fatal(err)
		}
	}

	if state.Phase != "ready" || state.Resets != 4 {
		t.Fatalf("bad final state: %+v", state)
	}
}

func TestSnapshotExcludesMachines(t *testing.T) {
	root := t.TempDir()
	vm := filepath.Join(root, "primary")
	cache := filepath.Join(root, "media")

	files := []string{"primary/key", "other/mago.json", "other/disk.img", "media/package", ".mago/key", ".git/config", "hello.txt"}

	for _, file := range files {
		writeFixture(t, filepath.Join(root, file), []byte(file))
	}

	var buf bytes.Buffer

	err := snapshot(t.Context(), &buf, root, vm, cache)
	if err != nil {
		t.Fatal(err)
	}

	reader := tar.NewReader(&buf)

	header, err := reader.Next()
	if err != nil || header.Name != "hello.txt" {
		t.Fatal(header, err)
	}

	_, err = reader.Next()
	if !errors.Is(err, io.EOF) {
		t.Fatal("private files in archive")
	}

	err = os.Symlink(vm, filepath.Join(root, "link"))
	if err == nil && snapshot(t.Context(), &buf, root, vm, cache) == nil {
		t.Fatal("accepted symlink")
	}
}

func TestResumableDownload(t *testing.T) {
	body := []byte("checked data")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "bytes=5-" {
			t.Error("wrong range")
		}

		w.Header().Set("Content-Range", "bytes 5-11/12")
		w.WriteHeader(http.StatusPartialContent)
		w.Write(body[5:])
	}))

	defer server.Close()

	target := filepath.Join(t.TempDir(), "test.bin")
	writeFixture(t, target+".part", body[:5])

	source := pin{server.URL, host.Digest(body)}

	err := fetch(t.Context(), target, source, "", 50)
	if err != nil {
		t.Fatal(err)
	}

	writeFixture(t, target, []byte("changed"))

	if fetch(t.Context(), target, source, "", 50) == nil {
		t.Fatal("corrupt cached file accepted")
	}
}

// Exercise the real SSH transport and scheduler with a loopback guest.
// Only the guest command responses and hypervisor exit are simulated.
func TestJobLifecycle(t *testing.T) {
	t.Run("snapshot", func(t *testing.T) {
		testJob(t, false, false, "")
	})

	t.Run("snapshot and shares", func(t *testing.T) {
		testJob(t, true, false, "")
	})

	t.Run("GPU registration before mounts and job", func(t *testing.T) {
		testJob(t, true, true, "")
	})

	t.Run("failed GPU shuts down without a job", func(t *testing.T) {
		testJob(t, false, true, "gpu")
	})

	t.Run("mount failure shuts down without a job", func(t *testing.T) {
		testJob(t, true, false, "setup")
	})

	t.Run("access denial shuts down without a job", func(t *testing.T) {
		testJob(t, true, false, "access")
	})
}

func testJob(t *testing.T, withMounts, gpu bool, failure string) {
	vm := newMachine(options{dir: t.TempDir(), action: "run", temporary: true, args: []string{"sh", "-c", "exit 37"}})
	vm.spec = testConfig()
	vm.work = t.TempDir()
	vm.output = filepath.Join(t.TempDir(), "output.tar")
	vm.source = t.TempDir()

	writeFixture(t, filepath.Join(vm.source, "main.c"), []byte("int main(){}"))

	err := host.SecureDir(filepath.Dir(vm.key))
	if err != nil {
		t.Fatal(err)
	}

	err = vm.createCredentials()
	if err != nil {
		t.Fatal(err)
	}

	if withMounts {
		vm.mounts = []mount{
			{Name: "src", Path: t.TempDir()},
			{Name: "out", Path: t.TempDir(), Writable: true},
		}

		err = vm.prepareMounts()
		if err != nil {
			t.Fatal(err)
		}
	}

	user, err := keySigner(vm.key)
	if err != nil {
		t.Fatal(err)
	}

	hostKey, err := newKey()
	if err != nil {
		t.Fatal(err)
	}

	hostSigner, err := ssh.ParsePrivateKey(pem.EncodeToMemory(hostKey))
	if err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	defer listener.Close()

	vm.live = active{ID: host.RandomHex(12), Port: listener.Addr().(*net.TCPAddr).Port, Action: "run", Mode: "headless", Temporary: true}

	policy := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != vm.spec.User || !bytes.Equal(key.Marshal(), user.PublicKey().Marshal()) {
			return nil, errors.New("bad user key")
		}

		return nil, nil
	}}

	policy.AddHostKey(hostSigner)

	child := &engine{finished: make(chan error, 1)}

	writeFixture(t, filepath.Join(vm.work, "serial.log"), []byte("vfs_unmountall(system) end\nnumMountedAPFSVolumes 0\n"))

	vm.live.SharedGPU = gpu
	hostLog := "guest halted reason=PowerOff\n"

	if failure == "gpu" {
		hostLog += "MAGO-GPU guest bundle status 0x00000003\n"
	} else if gpu {
		hostLog += "MAGO-GPU Vulkan " + testGPUModel + "\nMAGO-GPU guest accelerator registered\n"
	}

	writeFixture(t, filepath.Join(vm.work, "openvmm.log"), []byte(hostLog))

	served := make(chan error, 1)

	password := vm.password

	go func() {
		served <- serveTestGuest(listener, policy, vm.spec, child.finished, password, failure)
	}()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	client, err := vm.connect(ctx, true)
	if err != nil {
		t.Fatal(err)
	}

	client.Close()

	err = vm.sshConfig()
	if err != nil {
		t.Fatal(err)
	}

	sshPath, err := exec.LookPath("ssh")
	if err == nil {
		cmd := exec.CommandContext(ctx, sshPath, "-G", "-F", filepath.Join(vm.dir, "ssh_config"), vm.alias())

		settings, err := cmd.Output()
		if err != nil || !bytes.Contains(settings, []byte("hostkeyalias "+vm.hostID())) {
			t.Fatalf("bad ssh_config: %v", err)
		}
	}

	proof, err := vm.monitor(ctx, nil, child, "ready", receipt{}, vm.spec)
	if !proof.powerOff || !proof.unmounted {
		t.Fatalf("shutdown: %+v %v", proof, err)
	}

	serveErr := <-served
	if serveErr != nil {
		t.Fatal(serveErr)
	}

	if failure == "gpu" {
		if !retryFramebuffer(ctx, "auto", proof, err) || host.Exists(vm.output) {
			t.Fatalf("expected clean exit before job on GPU failure: %v", err)
		}

		return
	}

	if failure != "" {
		if err == nil || !strings.Contains(err.Error(), "VirtioFS") || host.Exists(vm.output) {
			t.Fatalf("expected mount failure before job: %v", err)
		}

		if failure == "access" && (!strings.Contains(err.Error(), "Network Volumes") || !strings.Contains(err.Error(), "--source")) {
			t.Fatalf("missing unattended alternative: %v", err)
		}

		return
	}

	if gpu && vm.live.HostGPU != testGPUModel {
		t.Error("active session did not retain the renderer's device name")
	}

	if !errors.Is(err, exitCode(37)) {
		t.Fatalf("job result: %v", err)
	}

	data, err := os.ReadFile(vm.output)
	if err != nil || len(data) != 1024 {
		t.Fatal("missing artifact archive", err)
	}
}

func serveTestGuest(listener net.Listener, policy *ssh.ServerConfig, spec config, finished chan<- error, password, failure string) error {
	identity := "cat /Library/Mago/identity && id -un"
	setup := "sudo -k -S -p '' -- /bin/sh -c " + quote(string(asset("guest/mount.sh"))) + " mago ro 'mago-src' rw 'mago-out'"
	access := "/bin/sh -c " + quote(string(asset("guest/mount-check.sh"))) + " mago '/Volumes/mago-src' '/Volumes/mago-out'"
	upload := "/usr/bin/tar -xf - -C " + workspace
	job := "cd " + workspace + " && export CI=true && exec 'sh' '-c' 'exit 37'"
	collect := "COPYFILE_DISABLE=1 /usr/bin/tar -cf - -C " + artifacts + " ."

	commands := []string{identity, identity}

	if password != "" {
		commands = append(commands, setup)

		if failure != "setup" {
			commands = append(commands, access)
		}
	}

	if failure == "" {
		commands = append(commands, "umask 077 && mkdir /Users/Shared/mago && mkdir "+workspace+" "+artifacts, upload, job, collect)
	}

	commands = append(commands, identity, "sudo -n /sbin/shutdown -h now")

	var index int

	for index < len(commands) {
		socket, err := listener.Accept()
		if err != nil {
			return err
		}

		socket.SetDeadline(time.Now().Add(6 * time.Second))

		server, channels, requests, err := ssh.NewServerConn(socket, policy)
		if err != nil {
			socket.Close()

			return err
		}

		go ssh.DiscardRequests(requests)

		for channel := range channels {
			stream, incoming, err := channel.Accept()
			if err != nil {
				return err
			}

			req := <-incoming
			if req == nil || req.Type != "exec" || index >= len(commands) || string(req.Payload[4:]) != commands[index] {
				server.Close()

				return fmt.Errorf("unexpected command at %d", index)
			}

			req.Reply(true, nil)

			status := uint32(0)

			switch commands[index] {
			case identity:
				fmt.Fprintln(stream, spec.ID)
				fmt.Fprintln(stream, spec.User)
			case setup:
				data, err := io.ReadAll(stream)
				if err != nil || string(data) != password+"\n" {
					return errors.New("expected sudo password on stdin")
				}

				if failure == "setup" {
					status = 1
				}
			case access:
				data, err := io.ReadAll(stream)
				if err != nil || len(data) != 0 {
					return errors.New("unexpected input to unprivileged mount check")
				}

				if failure == "access" {
					status = 77
				}
			case upload:
				header, err := tar.NewReader(stream).Next()
				if err != nil || header.Name != "main.c" {
					return errors.New("bad upload")
				}

				io.Copy(io.Discard, stream)
			case job:
				status = 37
			case collect:
				stream.Write(make([]byte, 1024))
			}

			stream.SendRequest("exit-status", false, ssh.Marshal(sshExitStatus{Status: status}))
			stream.Close()

			index++
			if index == len(commands) {
				finished <- nil

				break
			}
		}

		server.Close()
	}

	return nil
}
