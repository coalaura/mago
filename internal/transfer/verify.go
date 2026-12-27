package transfer

import (
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/coalaura/mago/internal/ui"
)

type cancelReader struct {
	ctx    context.Context
	stream io.Reader
}

func (reader *cancelReader) Read(buffer []byte) (int, error) {
	if reader.ctx.Err() != nil {
		return 0, reader.ctx.Err()
	}

	return reader.stream.Read(buffer)
}

func Reader(ctx context.Context, stream io.Reader) io.Reader {
	return &cancelReader{ctx, stream}
}

func VerifyFile(ctx context.Context, path, expected string) error {
	stat, err := os.Lstat(path)
	if err != nil {
		return err
	}

	if !stat.Mode().IsRegular() {
		return fmt.Errorf("expected a regular file: %s", path)
	}

	handle, err := os.Open(path)
	if err != nil {
		return err
	}

	defer handle.Close()

	hash := sha256.New()

	var writer io.Writer = hash

	if stat.Size() > 256<<20 {
		defer ui.Progress.Clear()

		ui.Log.Subln("Verifying " + strings.TrimSuffix(filepath.Base(path), ".part"))

		writer = io.MultiWriter(hash, &ui.Transfer{Label: "Verifying", Size: stat.Size(), Last: time.Now()})
	}

	_, err = io.Copy(writer, &cancelReader{ctx, handle})
	if err != nil {
		return err
	}

	if fmt.Sprintf("%x", hash.Sum(nil)) != expected {
		return fmt.Errorf("%s differs from the pinned SHA-256, restore the verified file or remove the cache entry", path)
	}

	return nil
}
