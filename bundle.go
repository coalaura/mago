package main

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"

	"github.com/coalaura/mago/internal/host"
)

//go:embed assets/boot.zip
var packed []byte

// The native build pins the exact ZIP that it links.
var bundleSHA string

// Only the VM supervisor needs these files. Read them once across installer reboots.
var bootFiles = sync.OnceValues(func() (map[string][]byte, error) {
	return unpack(packed, bundleSHA)
})

func unpack(data []byte, expected string) (map[string][]byte, error) {
	if expected != "" && host.Digest(data) != expected {
		return nil, errors.New("embedded boot bundle checksum mismatch")
	}

	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}

	files := make(map[string][]byte, len(reader.File))
	remaining := uint64(16 << 20)

	for _, entry := range reader.File {
		name := entry.Name
		if !fs.ValidPath(name) || strings.Contains(name, "\\") || !entry.Mode().IsRegular() || files[name] != nil || entry.UncompressedSize64 > remaining {
			return nil, fmt.Errorf("invalid boot entry %q", name)
		}

		remaining -= entry.UncompressedSize64

		files[name], err = fs.ReadFile(reader, name)
		if err != nil {
			return nil, fmt.Errorf("read boot entry %s: %w", name, err)
		}
	}

	return files, nil
}

// Callers treat the shared contents as read-only.
func asset(path string) []byte {
	files, err := bootFiles()
	if err != nil {
		panic(err)
	}

	if files[path] == nil {
		panic("missing boot asset: " + path)
	}

	return files[path]
}
