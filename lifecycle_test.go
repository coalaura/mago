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
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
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

	err = writeFile(name, data)
	if err != nil {
		t.Fatal(err)
	}
}

func TestDirectoryLease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "machine with spaces")
	vm := newMachine(options{dir: path, action: "create", license: true})

	err := secureDir(vm.private)
	if err != nil {
		t.Fatal(err)
	}

	lease, err := lock(vm.lease)
	if err != nil {
		t.Fatal(err)
	}

	defer lease.Close()

	_, err = lock(vm.lease)
	if !errors.Is(err, errBusy) {
		t.Fatalf("concurrent lock: %v", err)
	}

	err = vm.initialize()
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

	vm.live = active{ID: randomHex(12), Action: "start", Temporary: true}

	err = vm.publish()
	if err != nil {
		t.Fatal(err)
	}

	got, err := vm.current()
	if err != nil || got == nil || *got != vm.live {
		t.Fatalf("live state: %+v %v", got, err)
	}

	lease.Close()

	got, err = vm.current()
	if err != nil || got != nil {
		t.Fatal("stale live state accepted")
	}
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

	source := pin{server.URL, digest(body)}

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
	vm := newMachine(options{dir: t.TempDir(), action: "run", temporary: true, args: []string{"sh", "-c", "exit 37"}})
	vm.spec = testConfig()
	vm.work = t.TempDir()
	vm.output = filepath.Join(t.TempDir(), "output.tar")
	vm.source = t.TempDir()

	writeFixture(t, filepath.Join(vm.source, "main.c"), []byte("int main(){}"))

	err := secureDir(filepath.Dir(vm.key))
	if err != nil {
		t.Fatal(err)
	}

	err = vm.createCredentials()
	if err != nil {
		t.Fatal(err)
	}

	user, err := keySigner(vm.key)
	if err != nil {
		t.Fatal(err)
	}

	hostKey, err := newKey()
	if err != nil {
		t.Fatal(err)
	}

	host, err := ssh.ParsePrivateKey(pem.EncodeToMemory(hostKey))
	if err != nil {
		t.Fatal(err)
	}

	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	defer listener.Close()

	vm.live = active{ID: randomHex(12), Port: listener.Addr().(*net.TCPAddr).Port, Action: "run", Mode: "headless", Temporary: true}

	policy := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != vm.spec.User || !bytes.Equal(key.Marshal(), user.PublicKey().Marshal()) {
			return nil, errors.New("bad user key")
		}

		return nil, nil
	}}

	policy.AddHostKey(host)

	child := &engine{finished: make(chan error, 1)}

	writeFixture(t, filepath.Join(vm.work, "serial.log"), []byte("vfs_unmountall(system) end\nnumMountedAPFSVolumes 0\n"))
	writeFixture(t, filepath.Join(vm.work, "openvmm.log"), []byte("guest halted reason=PowerOff\n"))

	served := make(chan error, 1)

	go func() {
		served <- serveTestGuest(listener, policy, vm.spec, child.finished)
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
	if !errors.Is(err, exitCode(37)) || !proof.powerOff || !proof.unmounted {
		t.Fatalf("job result: %+v %v", proof, err)
	}

	err = <-served
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(vm.output)
	if err != nil || len(data) != 1024 {
		t.Fatal("missing artifact archive", err)
	}
}

func serveTestGuest(listener net.Listener, policy *ssh.ServerConfig, spec config, finished chan<- error) error {
	commands := []string{
		"cat /Library/Mago/identity && id -un",
		"cat /Library/Mago/identity && id -un",
		"umask 077 && mkdir /Users/Shared/mago && mkdir " + workspace + " " + artifacts,
		"/usr/bin/tar -xf - -C " + workspace,
		"cd " + workspace + " && export CI=true && exec 'sh' '-c' 'exit 37'",
		"COPYFILE_DISABLE=1 /usr/bin/tar -cf - -C " + artifacts + " .",
		"cat /Library/Mago/identity && id -un",
		"sudo -n /sbin/shutdown -h now",
	}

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

			switch index {
			case 0, 1, 6:
				fmt.Fprintln(stream, spec.ID)
				fmt.Fprintln(stream, spec.User)
			case 3:
				header, err := tar.NewReader(stream).Next()
				if err != nil || header.Name != "main.c" {
					return errors.New("bad upload")
				}

				io.Copy(io.Discard, stream)
			case 4:
				status = 37
			case 5:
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
