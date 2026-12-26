package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"golang.org/x/sys/unix"
)

func checkHost() error {
	kvm, err := os.OpenFile("/dev/kvm", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("KVM is required: %w", err)
	}

	return kvm.Close()
}

func secureDir(path string) error {
	err := os.MkdirAll(path, 0700)
	if err != nil {
		return err
	}

	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return errors.New("expected a private directory owned by this user")
	}

	return os.Chmod(path, 0700)
}

// Linux stores credentials as owner-only files in the private VM directory.
func protect(data []byte, encrypt bool) ([]byte, error) {
	return data, nil
}

func markSparse(file *os.File) error {
	return nil
}

func lock(path string) (*os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}

	err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB)
	if err != nil {
		file.Close()

		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, errBusy
		}

		return nil, err
	}

	return file, nil
}

func pinImage(path string, temporary bool) (*os.File, string, error) {
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, "", err
	}

	stat, err := file.Stat()
	if err != nil || !stat.Mode().IsRegular() {
		file.Close()

		return nil, "", errors.New("invalid VM image")
	}

	info := stat.Sys().(*syscall.Stat_t)
	if info.Nlink != 1 {
		file.Close()

		return nil, "", errors.New("hard-linked VM disk")
	}

	identity := fmt.Appendf(nil, "%d:%d", info.Dev, info.Ino)

	return file, digest(identity), nil
}

func prepareChild(cmd *exec.Cmd) {
	// A guest reading the terminal must stay in the foreground process group.
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   cmd.Stdin != os.Stdin,
		Pdeathsig: syscall.SIGKILL,
	}
}

func bindChild(cmd *exec.Cmd) (func(), error) {
	return func() {}, nil
}
