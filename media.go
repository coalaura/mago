package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/transfer"
	"github.com/coalaura/mago/internal/ui"
)

// Resolve only a new installation. A restart always follows its checkpoint,
// even when Apple has removed that product from the catalog.
func (vm *machine) selectInstaller(ctx context.Context) (installer, error) {
	switch vm.macos {
	case legacyInstaller.Version:
		return legacyInstaller, nil
	case bundledInstaller.Version:
		return bundledInstaller, nil
	}

	ui.Log.Subln("Checking Apple's Tahoe installers")
	defer ui.Heartbeat("Checking Apple's Tahoe installers")()

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	selected, err := discover(ctx, vm.macos, metadata)
	if err != nil && vm.macos == "" && ctx.Err() == nil {
		return installer{}, fmt.Errorf("%w. To skip discovery, specify --macos %s or --macos %s", err, bundledInstaller.Version, legacyInstaller.Version)
	}

	return selected, err
}

func (vm *machine) prepareMedia(ctx context.Context) error {
	selected := vm.state.Installer

	switch vm.state.Phase {
	case "prepare", "recovery":
		ui.Log.Stepln(fmt.Sprintf("Preparing macOS Tahoe %s (%s)", selected.Version, selected.Build))

		err := vm.fetchInstaller(ctx, selected)
		if err != nil {
			return err
		}
	case "install", "configure":
		// After the final installer reboot, account setup uses Recovery again.
	default:
		return nil
	}

	return vm.fetchRecovery(ctx, selected.Build)
}

func (vm *machine) fetchInstaller(ctx context.Context, selected installer) error {
	path := filepath.Join(vm.cache, selected.filename())

	if selected == legacyInstaller {
		vm.packageSHA = packageHash

		return fetch(ctx, path, pin{selected.URL, packageHash}, "", 32*gib)
	}

	list := path + ".integrityDataV1"

	err := fetch(ctx, list, pin{selected.URL + ".integrityDataV1", selected.Integrity}, "", 1<<20)
	if err != nil {
		return err
	}

	raw, err := readChunklist(list)
	if err != nil {
		return err
	}

	if host.Digest(raw) != selected.Integrity {
		return errors.New("installer integrity data changed")
	}

	chunks, err := chunkMap(raw, selected.Size, false)
	if err != nil {
		return err
	}

	return fetchChecked(ctx, path, selected.URL, "", 32*gib, func(name string) error {
		sum, err := verifyChunks(ctx, name, chunks)
		if err == nil {
			vm.packageSHA = sum
		}

		return err
	})
}

// The known Recovery environment works independently of the target
// installer. Reuse its exact pin, including for pre-0.6 checkpoints.
func (vm *machine) fetchRecovery(ctx context.Context, build string) error {
	legacy := filepath.Join(vm.cache, "BaseSystem.dmg")
	if host.Exists(legacy) {
		err := transfer.VerifyFile(ctx, legacy, recoveryHash)
		if err != nil {
			return err
		}

		vm.recoveryPath = legacy

		return nil
	}

	path := filepath.Join(vm.cache, "BaseSystem-"+build+".dmg")
	vm.recoveryPath = path

	err := os.MkdirAll(vm.cache, 0700)
	if err != nil {
		return err
	}

	lockFile, err := host.Lock(path + ".pair.lock")
	if err != nil {
		return fmt.Errorf("busy Recovery cache: %w", err)
	}

	defer lockFile.Close()

	list := path + ".chunklist"

	if host.Exists(path) {
		raw, err := readChunklist(list)
		if err != nil {
			return err
		}

		chunks, err := chunkMap(raw, 0, true)
		if err != nil {
			return err
		}

		_, err = verifyChunks(ctx, path, chunks)
		return err
	}

	ui.Log.Subln("Requesting Apple Recovery")

	lookup, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	done := ui.Heartbeat("Requesting Apple Recovery")
	assets, err := recoveryAsset(lookup)
	done()

	if err != nil {
		return err
	}

	raw, err := metadata(lookup, assets["CU"], "AssetToken="+assets["CT"], 1<<20)
	if err != nil {
		return err
	}

	chunks, err := chunkMap(raw, 0, true)
	if err != nil {
		return err
	}

	err = host.WriteFile(list, raw)
	if err != nil {
		return err
	}

	return fetchChecked(ctx, path, assets["AU"], "AssetToken="+assets["AT"], 4*gib, func(name string) error {
		_, err := verifyChunks(ctx, name, chunks)
		return err
	})
}

func readChunklist(path string) ([]byte, error) {
	stat, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}

	if !stat.Mode().IsRegular() || stat.Size() > 1<<20 {
		return nil, errors.New("invalid cached chunklist")
	}

	return os.ReadFile(path)
}
