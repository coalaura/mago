package arm64

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/ui"
)

const repairROMSize = 335_096

// Direct restore doesn't inherit the DFU ROM's private generator. Use our own
// generator for the system ticket and its on-disk IM4R.
func (session *restoreSession) newBootNonce() {
	rand.Read(session.bootNonce[:])
	hash := bootNonceHash(session.bootNonce)
	session.nonces.ap = hash[:]
}

func prepareBootSlot(ctx context.Context, self, dir, rom, version string, fresh *restoreSession) error {
	session, err := newRestoreSession(dir, nil, nil, version)
	if err != nil {
		return err
	}

	file, err := os.OpenFile(filepath.Join(dir, "aux.img"), os.O_RDWR, 0)
	if err != nil {
		return err
	}

	defer file.Close()

	original := make([]byte, restoreDisks[0].size)

	_, err = file.ReadAt(original, 0)
	if err != nil {
		return err
	}

	slot, err := readBootSlot(original, session.ecid)
	if err != nil {
		return err
	}

	needed, err := slot.needsRepair()
	if err != nil || !needed {
		return err
	}

	firmware, err := os.Open(rom)
	if err != nil {
		return err
	}

	raw, err := io.ReadAll(io.LimitReader(firmware, 1<<20))
	firmware.Close()

	if err != nil {
		return err
	}

	if len(raw) != repairROMSize || romSeal(raw) != installedSeal {
		return errors.New("repair requires the verified " + IPSWBuild + " AVPBooter")
	}

	ticket := slot.images[0].Manifest.Bytes
	logoNonce := slot.images[1].nonce
	hash, _ := ticketNonce(ticket)

	// A matching nonce in the adjacent logo suffices without a signing request.
	switch {
	case hash == bootNonceHash(logoNonce):
		session.systemTicket = ticket
		session.bootNonce = logoNonce
		ui.Debug("VMApple | recovered matching boot nonce from the AUX logo")
	case fresh != nil:
		if !bytes.Equal(ticket, fresh.systemTicket) {
			return errors.New("AUX differs from this install's system ticket")
		}

		session = fresh
	default:
		if !ui.Quiet {
			ui.Log.Stepln("Missing LLB boot nonce. Requesting fresh Apple personalization for this VM")
		}

		err = requestBootTicket(ctx, self, dir, session)
		if err != nil {
			return err
		}
	}

	payload, err := slot.personalize(session.systemTicket, session.bootNonce, session.ecid)
	if err != nil {
		return err
	}

	end := bootHeaderArea + max(len(payload), slot.size)
	extra := original[bootHeaderArea+slot.size : end]

	if len(bytes.Trim(extra, "\x00")) != 0 {
		return errors.New("new ticket would overwrite occupied AUX data")
	}

	staged := make([]byte, end)
	copy(staged, original[:bootHeaderArea])
	copy(staged[bootHeaderArea:], payload)

	err = probeBootSlot(ctx, self, raw, session.ecid, staged)
	if err != nil {
		return err
	}

	err = ctx.Err()
	if err != nil {
		return err
	}

	ui.Debug("VMApple | staged LLB accepted by AVPBooter, first RAM dispatch PC=0x70048000")

	return commitBootSlot(file, original, staged[bootHeaderArea:])
}

// Only an explicit repair of an existing machine can request a new ticket.
func requestBootTicket(ctx context.Context, self, dir string, session *restoreSession) error {
	media, err := loadRestoreMedia(ctx, "apple")
	if err != nil {
		return fmt.Errorf("reading Apple build manifest: %w", err)
	}

	client, err := newSigningClient()
	if err != nil {
		return err
	}

	defer client.CloseIdleConnections()

	session.signing = client
	session.media = media
	session.ctx = ctx

	session.nonces, err = readFirmwareNonces(ctx, self, dir)
	if err != nil {
		return fmt.Errorf("reading VMApple DFU identity: %w", err)
	}

	session.newBootNonce()

	_, err = session.ticket(false)

	return err
}

// A USB status query alone isn't success. Require the pinned AVPBooter to hand off to the staged LLB.
func probeBootSlot(ctx context.Context, self string, raw []byte, ecid uint64, data []byte) error {
	dir, err := os.MkdirTemp("", "mago-llb-*")
	if err != nil {
		return err
	}

	defer os.RemoveAll(dir)

	err = os.WriteFile(filepath.Join(dir, "ecid"), fmt.Appendf(nil, "%016x\n", ecid), 0600)
	if err != nil {
		return err
	}

	// Stage only the ROM, boot headers and slot. Leave NVRAM and the rest of AUX empty.
	aux := filepath.Join(dir, "aux.img")

	err = os.WriteFile(aux, data, 0600)
	if err != nil {
		return err
	}

	err = os.Truncate(aux, restoreDisks[0].size)
	if err != nil {
		return err
	}

	path := filepath.Join(dir, installedROMName)

	err = os.WriteFile(path, raw, 0600)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	cmd := arm64Command(ctx, self, "--single-process", "--ovm-arm64", "verify-llb", path, dir)
	host.PrepareChild(cmd)

	err = cmd.Run()
	if err != nil {
		return fmt.Errorf("AVPBooter did not reach the LLB, AUX unchanged: %w", err)
	}

	return nil
}

// The supervisor holds the machine lock. Back up AUX and keep its file identity
// by updating only the boot slot in place.
func commitBootSlot(file *os.File, original, payload []byte) error {
	backup, err := os.CreateTemp(filepath.Dir(file.Name()), "aux-before-boot-*.img")
	if err != nil {
		return err
	}

	_, writeErr := backup.Write(original)

	err = errors.Join(writeErr, backup.Sync(), backup.Close())
	if err != nil {
		os.Remove(backup.Name())

		return err
	}

	if !ui.Quiet {
		ui.Log.Subf("Original AUX saved in %s\n", backup.Name())
	}

	buf := make([]byte, len(original))

	_, err = file.ReadAt(buf, 0)
	if err != nil {
		return err
	}

	if !bytes.Equal(buf, original) {
		return errors.New("AUX changed during boot preparation")
	}

	write := func(data []byte) error {
		_, err := file.WriteAt(data, bootHeaderArea)
		if err != nil {
			return err
		}

		err = file.Sync()
		if err != nil {
			return err
		}

		check := buf[bootHeaderArea : bootHeaderArea+len(data)]

		_, err = file.ReadAt(check, bootHeaderArea)
		if err != nil {
			return err
		}

		if !bytes.Equal(check, data) {
			return errors.New("AUX readback mismatch")
		}

		return nil
	}

	err = write(payload)
	if err != nil {
		rollback := write(original[bootHeaderArea : bootHeaderArea+len(payload)])
		return fmt.Errorf("writing AUX (backup %s): %w", backup.Name(), errors.Join(err, rollback))
	}

	return nil
}
