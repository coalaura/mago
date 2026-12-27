package host

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

var ErrBusy = errors.New("machine is already in use")

func CacheDir() string {
	path := os.Getenv("MAGO_CACHE")
	if path != "" {
		return path
	}

	return filepath.Join(".mago", "cache")
}

func Exists(name string) bool {
	_, err := os.Lstat(name)
	return !errors.Is(err, os.ErrNotExist)
}

func ReadJSON(name string, dest any) error {
	data, err := os.ReadFile(name)
	if err != nil {
		return err
	}

	return json.Unmarshal(data, dest)
}

func SaveJSON(name string, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}

	return WriteFile(name, append(data, '\n'))
}

func WriteFile(path string, raw []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".write-*")
	if err != nil {
		return err
	}

	defer os.Remove(file.Name())

	_, writeErr := file.Write(raw)

	err = errors.Join(writeErr, file.Sync(), file.Close())
	if err != nil {
		return err
	}

	return os.Rename(file.Name(), path)
}
