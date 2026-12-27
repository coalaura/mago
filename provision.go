package main

import (
	"context"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/pbkdf2"
	"howett.net/plist"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/ui"
)

type receipt struct {
	nonce  string
	offset int64
}

func (vm *machine) install(ctx context.Context, hard <-chan struct{}) error {
	started := time.Now()

	if vm.state.Phase == "recovery" && vm.state.Handoff {
		return errors.New("prior installer handoff has no confirmed reboot, refusing to run it twice. Check .mago/logs")
	}

	err := vm.prepareMedia(ctx)
	if err != nil {
		return err
	}

	if vm.state.Phase == "prepare" {
		name := vm.diskPath
		if !host.Exists(name) {
			temp := filepath.Join(vm.private, "new.img")
			os.Remove(temp)

			_, err = volume(ctx, temp, "MAGONEW", vm.state.Guard, int64(vm.spec.Disk)*gib, map[string][]byte{"MAGONEW.TXT": []byte(strings.ToLower(vm.state.Guard))})
			if err != nil {
				return err
			}

			if host.Exists(name) {
				return errors.New("unexpected existing disk")
			}

			err = os.Rename(temp, name)
			if err != nil {
				return err
			}
		}

		handle, ident, err := host.PinImage(name, true)
		if err != nil {
			return err
		}

		store, err := storeID(handle, vm.state.Guard)
		handle.Close()

		if err != nil || store != "" {
			return errors.New("expected the new machine's exact GPT guard")
		}

		vm.state.FileID = ident
		vm.spec.FileID = ident
		vm.state.Phase = "recovery"

		err = host.SaveJSON(vm.statePath, vm.state)
		if err != nil {
			return err
		}
	}

	if vm.mode == "watch" {
		ui.Log.Subln("View only. Closing the window keeps installation running. A new window opens after each restart.")
	}

	for vm.state.Phase != "ready" {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		phase := vm.state.Phase

		label := map[string]string{"recovery": "Preparing installation", "install": "Installing macOS", "configure": "Configuring account and SSH", "verify": "Verifying installed system", "confirm": "Confirming a second cold boot"}[phase]
		if label == "" || vm.state.Resets > 8 {
			return errors.New("invalid or exhausted installation checkpoint")
		}

		ui.Log.Stepln(label)

		evidence, err := vm.boot(ctx, hard, phase)
		if err != nil {
			return err
		}

		err = vm.state.advance(evidence)
		if err != nil {
			return fmt.Errorf("%s: %w (logs in %s)", phase, err, vm.work)
		}

		err = host.SaveJSON(vm.statePath, vm.state)
		if err != nil {
			return err
		}

		if evidence.reset {
			ui.Log.Subln("Installer restarted the guest")
		}
	}

	ui.Log.Successln(fmt.Sprintf("Installed macOS Tahoe %s (%s) in %s", vm.spec.MacOS, vm.spec.Build, time.Since(started).Round(time.Second)))

	if ui.Interactive() && !vm.stdin {
		password, err := vm.adminPassword()
		if err != nil {
			return err
		}

		ui.Log.Subln("Username  " + vm.spec.User)
		ui.Log.Subln("Password  " + password)
	}

	ui.Log.Subln(fmt.Sprintf("Start with mago start \"%s\"", vm.dir))

	return nil
}

func (state *checkpoint) advance(proof evidence) error {
	switch state.Phase {
	case "recovery", "install":
		if !proof.reset || state.Resets >= 8 {
			return errors.New("missing installer reset or reset limit exceeded")
		}

		if state.Phase == "recovery" && proof.marker != "INSTALLER" {
			return errors.New("missing installer handoff")
		}

		if state.Phase == "install" && proof.lastInstaller {
			state.Phase = "configure"
		} else {
			state.Phase = "install"
		}

		state.Handoff = false
		state.Resets++
	case "configure":
		if !proof.powerOff || proof.marker != "CONFIGURED" {
			return errors.New("missing account confirmation or power off")
		}

		state.Phase = "verify"
	case "verify", "confirm":
		if !proof.powerOff || !proof.unmounted || !proof.verified || !proof.display || !proof.hardware {
			return errors.New("missing clean shutdown, guest, CPU, display or device evidence")
		}

		if state.Phase == "verify" {
			state.Phase = "confirm"
		} else {
			state.Phase = "ready"
		}
	default:
		return errors.New("invalid phase")
	}

	return nil
}

func (vm *machine) recoveryTools(ctx context.Context, store string) (receipt, error) {
	defer ui.Heartbeat("Preparing installation media")()

	phase := vm.state.Phase
	work := vm.work

	id := host.UUID()
	nonce := host.RandomHex(16)

	files := map[string][]byte{
		"JOB.ID":     []byte(nonce),
		"STATUS.BIN": make([]byte, 512),
	}

	fields := map[string]string{
		"TOOLS":  id,
		"UUID":   vm.state.Guard,
		"BYTES":  fmt.Sprint(int64(vm.spec.Disk) * gib),
		"USER":   vm.spec.User,
		"TOKEN":  vm.spec.ID,
		"NONCE":  nonce,
		"BUILD":  vm.state.Installer.Build,
		"STORE":  store,
		"GUID":   vm.state.Account,
		"VOLUME": vm.state.Volume,
	}

	render := func(name string) string {
		data := string(asset("guest/" + name))

		for key, value := range fields {
			data = strings.ReplaceAll(data, "@"+key+"@", value)
		}

		return data
	}

	var script string

	if phase == "recovery" {
		pkg, err := os.Open(filepath.Join(vm.cache, vm.state.Installer.filename()))
		if err != nil {
			return receipt{}, err
		}

		defer pkg.Close()

		info, err := pkg.Stat()
		if err != nil {
			return receipt{}, err
		}

		size := info.Size()

		data, err := installerPayload(pkg, size)
		if err != nil {
			return receipt{}, err
		}

		files["APP.TAR"], err = appArchive(data)
		if err != nil {
			return receipt{}, err
		}

		fields["PKGSIZE"] = fmt.Sprint(size)
		fields["PKGHASH"] = vm.packageSHA

		ui.Log.Subln("Mapping the verified installer read-only")

		fields["PACKAGE"] = host.UUID()
		fields["STAGE"] = host.UUID()
		fields["STAGEBYTES"] = fmt.Sprint(stageSize(size))

		err = installerDisks(ctx, work, pkg.Name(), size, fields["PACKAGE"], fields["STAGE"])
		if err != nil {
			return receipt{}, err
		}

		if store == "" && vm.state.Volume == "" {
			script = render("guard.sh") + render("format.sh")
		} else if store != "" && validID(vm.state.Volume) {
			script = render("store.sh") + render("restage.sh")
		} else {
			return receipt{}, errors.New("cannot establish the formatted volume identity")
		}

		script = render("stage.sh") + script + render("install.sh")
	} else {
		if store == "" {
			return receipt{}, errors.New("no installed APFS container")
		}

		assets := []string{"SETUP.PLS", "UI.PLS", "REGION.PLS", "INPUT.PLS", "DIAG.PLS", "ADLIB.PLS", "DAEMON.PLS"}

		for _, name := range assets {
			files[name] = asset("assets/" + name)
		}

		signer, err := keySigner(vm.key)
		if err != nil {
			return receipt{}, err
		}

		files["KEY.PUB"] = publicKey(signer)

		password, err := vm.adminPassword()
		if err != nil {
			return receipt{}, err
		}

		files["USER.BIN"], err = account(vm.spec.User, vm.state.Account, password)
		if err != nil {
			return receipt{}, err
		}

		files["STOP"] = []byte(vm.spec.User + " ALL=(root) NOPASSWD: /sbin/shutdown -h now\n")
		files["SSH"] = []byte(render("ssh.sh"))
		files["SSHD.CFG"] = []byte(render("sshd.conf"))

		err = wallpaperFiles(files, time.Now().UTC())
		if err != nil {
			return receipt{}, fmt.Errorf("prepare desktop appearance: %w", err)
		}

		script = render("store.sh") + render("configure.sh")
	}

	offset, err := volume(ctx, filepath.Join(work, "tools.img"), "MAGOTOOLS", id, 0, files)
	if err != nil {
		return receipt{}, err
	}

	command := strings.ReplaceAll(render("go.sh"), "@TASK@", script)

	ui.Log.Subln("Preparing unattended Recovery")

	err = recoveryDisk(ctx, vm.recoveryPath, filepath.Join(work, "recovery.img"), []byte(command))
	return receipt{nonce, offset}, err
}

func account(name, id, password string) ([]byte, error) {
	salt := make([]byte, 32)
	rand.Read(salt)

	entropy := pbkdf2.Key([]byte(password), salt, 225000, 128, sha512.New)

	shadow, err := plist.Marshal(dict{"SALTED-SHA512-PBKDF2": dict{"salt": salt, "iterations": 225000, "entropy": entropy}}, plist.BinaryFormat)
	if err != nil {
		return nil, err
	}

	record := dict{
		"name":                     []string{name},
		"realname":                 []string{name},
		"generateduid":             []string{id},
		"uid":                      []string{"501"},
		"gid":                      []string{"20"},
		"home":                     []string{"/Users/" + name},
		"shell":                    []string{"/bin/zsh"},
		"passwd":                   []string{"********"},
		"authentication_authority": []string{";ShadowHash;HASHLIST:<SALTED-SHA512-PBKDF2>"},
		"ShadowHashData":           [][]byte{shadow},
		"_writers_passwd":          []string{name},
		"_writers_picture":         []string{name},
		"_writers_realname":        []string{name},
	}

	return plist.Marshal(record, plist.BinaryFormat)
}
