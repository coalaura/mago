package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	mathbig "math/big"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/coalaura/mago/internal/transfer"
	"github.com/coalaura/mago/internal/ui"
)

const (
	chunkHeaderSize = 36
	chunkEntrySize  = 4 + sha256.Size

	// Apple EFI ROM public key 1, big endian. Recovery negotiation uses
	// HTTP, so only a signed chunklist can authorize a new BaseSystem.
	// https://github.com/acidanthera/OpenCorePkg/blob/master/Utilities/macrecovery/macrecovery.py
	appleRecoveryKey = "C3E748CAD9CD384329E10E25A91E43E1A762FF529ADE578C935BDDF9B13F2179" +
		"D4855E6FC89E9E29CA12517D17DFA1EDCE0BEBF0EA7B461FFE61D94E2BDF72C1" +
		"96F89ACD3536B644064014DAE25A15DB6BB0852ECBD120916318D1CCDEA3C84C" +
		"92ED743FC176D0BACA920D3FCF3158AFF731F88CE0623182A8ED67E650515F75" +
		"745909F07D415F55FC15A35654D118C55A462D37A3ACDA08612F3F3F6571761E" +
		"FCCBCC299AEE99B3A4FD6212CCFFF5EF37A2C334E871191F7E1C31960E010A54" +
		"E86FA3F62E6D6905E1CD57732410A3EB0C6B4DEFDABE9F59BF1618758C751CD5" +
		"6CEF851D1C0EAA1C558E37AC108DA9089863D20E2E7E4BF475EC66FE6B3EFDCF"
)

type chunk struct {
	size int64
	hash []byte
}

// Apple CNKL v1. InstallAssistant's type 2 list is a checksum, authenticated
// by the HTTPS catalog lookup and pinned in the VM checkpoint. Never accept
// it as proof of authenticity for Internet Recovery.
func chunkMap(raw []byte, expected int64, recovery bool) ([]chunk, error) {
	if len(raw) < chunkHeaderSize || string(raw[:4]) != "CNKL" || little.Uint32(raw[4:]) != chunkHeaderSize {
		return nil, errors.New("invalid Apple chunklist header")
	}

	if raw[8] != 1 || raw[9] != 1 || raw[11] != 0 || little.Uint64(raw[20:]) != chunkHeaderSize {
		return nil, errors.New("invalid Apple chunklist header")
	}

	count := little.Uint64(raw[12:])
	if count == 0 || count > uint64((len(raw)-chunkHeaderSize)/chunkEntrySize) || little.Uint64(raw[28:]) != chunkHeaderSize+count*chunkEntrySize {
		return nil, errors.New("invalid Apple chunklist length")
	}

	end := chunkHeaderSize + int(count)*chunkEntrySize
	hash := sha256.Sum256(raw[:end])
	sig := raw[end:]

	if recovery {
		if raw[10] != 1 || len(sig) != 256 {
			return nil, errors.New("expected signed Apple Recovery chunklist")
		}

		modulus, _ := new(mathbig.Int).SetString(appleRecoveryKey, 16)

		signature := bytes.Clone(sig)
		slices.Reverse(signature)

		err := rsa.VerifyPKCS1v15(&rsa.PublicKey{N: modulus, E: 65537}, crypto.SHA256, hash[:], signature)
		if err != nil {
			return nil, fmt.Errorf("verify Apple Recovery signature: %w", err)
		}
	} else if raw[10] != 2 || !bytes.Equal(sig, hash[:]) {
		return nil, errors.New("invalid installer chunklist checksum")
	}

	chunks := make([]chunk, 0, count)

	var total int64

	for pos := chunkHeaderSize; pos < end; pos += chunkEntrySize {
		size := int64(little.Uint32(raw[pos:]))
		if size == 0 {
			return nil, errors.New("empty Apple media chunk")
		}

		chunks = append(chunks, chunk{size, raw[pos+4 : pos+chunkEntrySize]})
		total += size
	}

	if recovery && total > 4*gib || !recovery && total != expected {
		return nil, errors.New("unexpected Apple media size")
	}

	return chunks, nil
}

// Verify every byte, including a resumed prefix, and derive the whole-file
// SHA-256 for the guest's SharedSupport copy in the same pass.
func verifyChunks(ctx context.Context, path string, chunks []chunk) (string, error) {
	stat, err := os.Lstat(path)
	if err != nil {
		return "", err
	}

	if !stat.Mode().IsRegular() {
		return "", errors.New("expected regular Apple media file")
	}

	file, err := os.Open(path)
	if err != nil {
		return "", err
	}

	defer file.Close()
	defer ui.Progress.Clear()

	ui.Log.Subln("Verifying " + filepath.Base(path))

	total := sha256.New()
	meter := &ui.Transfer{Label: "Verifying", Size: stat.Size(), Last: time.Now()}
	stream := io.TeeReader(transfer.Reader(ctx, file), io.MultiWriter(total, meter))
	buf := make([]byte, 128<<10)
	hash := sha256.New()

	var sum [sha256.Size]byte

	for index, part := range chunks {
		hash.Reset()

		size, err := io.CopyBuffer(hash, io.LimitReader(stream, part.size), buf)
		if err != nil {
			return "", err
		}

		if size != part.size || !bytes.Equal(hash.Sum(sum[:0]), part.hash) {
			return "", fmt.Errorf("%s failed Apple SHA-256 verification at chunk %d", path, index+1)
		}
	}

	_, err = file.Read(buf[:1])
	if !errors.Is(err, io.EOF) {
		return "", errors.New("trailing data after last Apple media chunk")
	}

	return fmt.Sprintf("%x", total.Sum(sum[:0])), nil
}
