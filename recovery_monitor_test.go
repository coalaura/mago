package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/coalaura/mago/internal/host"
)

const jobExit = "com.apple.xpc.launchd|2026-12-21 15:33:54.704365 (system/local.mago.recovery [61]) <Notice>: exited due to exit(0), ran for 253ms\n"

func recoverySession(t *testing.T) *monitor {
	t.Helper()

	vm := newMachine(options{dir: t.TempDir(), action: "create"})
	vm.work = t.TempDir()
	vm.state.Guard = host.UUID()
	vm.state.Phase = "recovery"

	writeFixture(t, vm.statePath, []byte("{}"))

	return &monitor{vm: vm, phase: "recovery", receipt: receipt{nonce: "this-boot"}, began: time.Now(), stage: "Booting macOS"}
}

func freshSession(t *testing.T) *monitor {
	t.Helper()

	session := recoverySession(t)
	vm := session.vm

	_, err := volume(t.Context(), vm.diskPath, "MAGONEW", vm.state.Guard, 0, map[string][]byte{"MAGONEW.TXT": []byte(strings.ToLower(vm.state.Guard))})
	if err != nil {
		t.Fatal(err)
	}

	session.receipt.offset, err = volume(t.Context(), filepath.Join(vm.work, "tools.img"), "MAGOTOOLS", host.UUID(), 0, map[string][]byte{"STATUS.BIN": make([]byte, 512)})
	if err != nil {
		t.Fatal(err)
	}

	return session
}

func observeLog(t *testing.T, session *monitor, text string) {
	t.Helper()

	writeFixture(t, filepath.Join(session.vm.work, "serial.log"), []byte(text))

	session.observe()

	if session.result != nil {
		t.Fatal(session.result)
	}
}

func TestRecoverySilentExit(t *testing.T) {
	session := freshSession(t)

	duplicate := "(system) <Error>: Failed to bootstrap path: path = /System/Library/LaunchDaemons/local.mago.recovery.plist, error = 37: Operation already in progress\n"
	otherExit := strings.Replace(jobExit, "local.mago.recovery", "local.other", 1)
	noise := duplicate + otherExit + "MAGO1 other-boot LAUNCHD\n"

	observeLog(t, session, noise)

	if !session.recovery.exited.IsZero() || session.seen != "" {
		t.Fatal("unrelated log activity counted")
	}

	observeLog(t, session, noise+jobExit+"failed lookup: name = com.apple.dock.fullscreen\n")

	when := session.recovery.exited
	if when.IsZero() || session.recovery.reason != "exit(0)" {
		t.Fatal("missed silent exit")
	}

	err := session.checkRecovery(when.Add(time.Second))
	if err != nil {
		t.Fatal("no grace period", err)
	}

	err = session.checkRecovery(when.Add(4 * time.Second))
	if err == nil || !strings.Contains(err.Error(), "exit(0)") {
		t.Fatal("missing startup failure", err)
	}

	if session.vm.state.Phase != "recovery" || session.vm.state.Handoff || session.vm.state.Volume != "" {
		t.Fatal("advanced checkpoint")
	}
}

func TestRecoveryPreservesAmbiguousDisk(t *testing.T) {
	tests := []string{"changed guard", "inaccessible tools", "nonblank receipt", "missing disk", "progress", "recorded volume", "configure", "prior reset"}

	for _, test := range tests {
		t.Run(test, func(t *testing.T) {
			session := freshSession(t)
			path := filepath.Join(session.vm.work, "tools.img")
			text := jobExit

			switch test {
			case "changed guard":
				session.vm.state.Guard = host.UUID()
			case "inaccessible tools":
				session.receipt.offset = 1 << 40
			case "nonblank receipt":
				file, err := os.OpenFile(path, os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}

				_, err = file.WriteAt([]byte("MAGO1 this-boot RECOVERY\n"), session.receipt.offset)
				file.Close()

				if err != nil {
					t.Fatal(err)
				}
			case "missing disk":
				session.vm.diskPath = filepath.Join(session.vm.work, "absent")
			case "progress":
				text = "MAGO1 this-boot LAUNCHD\n" + text
			case "recorded volume":
				session.vm.state.Volume = host.UUID()
			case "configure":
				session.phase = "configure"
			case "prior reset":
				session.vm.state.Resets = 1
			}

			observeLog(t, session, text)

			err := session.checkRecovery(session.recovery.exited.Add(4 * time.Second))
			if err != nil || !session.recovery.reportedExit {
				t.Fatal("expected warning only", err)
			}
		})
	}
}

func TestRecoveryDelayedHandoff(t *testing.T) {
	tags := []string{"INSTALLER", "CONFIGURED"}

	for _, tag := range tags {
		session := recoverySession(t)

		if tag == "CONFIGURED" {
			session.phase = "configure"
		}

		observeLog(t, session, jobExit)
		observeLog(t, session, jobExit+"MAGO1 this-boot LAUNCHD\nMAGO1 this-boot "+tag+"\n")

		err := session.checkRecovery(session.began.Add(30 * time.Minute))
		if err != nil || session.recovery.warned || session.recovery.reportedExit {
			t.Fatal("false warning after", tag, err)
		}
	}
}

func TestRecoveryStallIgnoresLogNoise(t *testing.T) {
	session := recoverySession(t)
	observeLog(t, session, "Recovery Spring[150]: failed lookup\n")

	err := session.checkRecovery(session.began.Add(90 * time.Second))
	if err != nil || !session.recovery.warned {
		t.Fatal("missing startup warning", err)
	}

	marker := "MAGO1 this-boot LAUNCHD\n"
	observeLog(t, session, marker)

	since := session.recovery.lastMarker
	if session.recovery.warned || since.IsZero() {
		t.Fatal("progress did not clear warning")
	}

	observeLog(t, session, marker+"more Recovery noise\n")

	err = session.checkRecovery(since.Add(5 * time.Minute))
	if err != nil || !session.recovery.warned {
		t.Fatal("missing milestone warning", err)
	}
}

func TestWatchArguments(t *testing.T) {
	modes := []string{"watch", "windowless", "native"}

	for _, mode := range modes {
		args := bootArguments("MSVM.fd", testConfig(), mode, 0)
		if !slices.Contains(args, "--gfx") || slices.Contains(args, "--ovm-watch") != (mode == "watch") || slices.Contains(args, "--ovm-window") != (mode != "windowless") || slices.Contains(args, "--vnc-listen") {
			t.Fatalf("%s: %v", mode, args)
		}
	}
}

func TestExtractionFailureKeepsVolume(t *testing.T) {
	session := recoverySession(t)

	volumeID := host.UUID()
	markers := "MAGO1 this-boot VOLUMEID " + volumeID + "\nMAGO1 this-boot FORMATTED\nMAGO1 this-boot EXTRACTING\n"
	tarError := "Install macOS Tahoe.app/Contents/version.plist: Truncated input file (needed 40 bytes, only 0 available): Unknown error: -1\n"
	failedExit := strings.Replace(jobExit, "exit(0)", "exit(1)", 1)

	text := markers + tarError + "MAGO1 this-boot FAILEDEXTRACTING\n" + failedExit
	observeLog(t, session, text)

	err := session.checkRecovery(session.recovery.exited.Add(4 * time.Second))
	if err != nil || session.recovery.reportedExit || session.recovery.warned {
		t.Fatal("expected failure trap to handle power off", err)
	}

	_, err = session.final(nil)
	if err == nil || !strings.Contains(err.Error(), "APP.TAR") || !strings.Contains(err.Error(), "needed 40 bytes") {
		t.Fatal("lost the extraction error", err)
	}

	var saved checkpoint

	err = host.ReadJSON(session.vm.statePath, &saved)
	if err != nil || saved.Volume != volumeID || saved.Phase != "recovery" || saved.Handoff {
		t.Fatal("lost the recovery checkpoint", err)
	}
}
