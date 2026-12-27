package main

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/transfer"
	"github.com/coalaura/mago/internal/ui"
)

const (
	workspace = "/Users/Shared/mago/workspace"
	artifacts = "/Users/Shared/mago/artifacts"
)

func (vm *machine) job(ctx context.Context, client *ssh.Client) error {
	if vm.action == "provision" {
		if vm.clt {
			err := vm.ensureTools(ctx, client, true)
			if err != nil {
				return err
			}
		}

		if vm.script != "" {
			ui.Log.Subln("Running provisioning script")

			return remote(ctx, client, "/bin/bash -eo pipefail -s", bytes.NewReader(vm.jobScript), os.Stdout, os.Stderr)
		}

		return nil
	}

	setup := "umask 077 && mkdir /Users/Shared/mago && mkdir " + workspace + " " + artifacts

	err := remote(ctx, client, setup, nil, io.Discard, os.Stderr)
	if err != nil {
		return fmt.Errorf("create private guest workspace: %w", err)
	}

	if vm.source != "" {
		ui.Log.Subln("Uploading workspace")

		err = vm.upload(ctx, client)
		if err != nil {
			return err
		}
	}

	ui.Log.Subln("Running job")

	var script io.Reader

	command := "cd " + workspace + " && export CI=true && "

	if vm.script != "" {
		command += "/bin/bash -eo pipefail -s"
		script = bytes.NewReader(vm.jobScript)
	} else {
		var args []string

		for _, arg := range vm.args {
			args = append(args, quote(arg))
		}

		command += "exec " + strings.Join(args, " ")
	}

	result := remote(ctx, client, command, script, os.Stdout, os.Stderr)

	if vm.output != "" && ctx.Err() == nil {
		ui.Log.Subln("Collecting artifacts")

		err = vm.collect(ctx, client)
		if err != nil {
			return fmt.Errorf("collect artifacts: %w", err)
		}
	}

	return result
}

func (vm *machine) upload(ctx context.Context, client *ssh.Client) error {
	folder, err := filepath.Abs(vm.source)
	if err != nil {
		return err
	}

	folder, err = filepath.EvalSymlinks(folder)
	if err != nil {
		return err
	}

	vmPath, err := filepath.EvalSymlinks(vm.dir)
	if err != nil {
		return err
	}

	cache, err := filepath.Abs(vm.cache)
	if err != nil {
		return err
	}

	if inside(vmPath, folder) || inside(cache, folder) {
		return errors.New("refusing to upload VM data")
	}

	reader, writer := io.Pipe()
	done := make(chan error, 1)

	go func() {
		err := snapshot(ctx, writer, folder, vmPath, cache)
		writer.CloseWithError(err)
		done <- err
	}()

	err = remote(ctx, client, "/usr/bin/tar -xf - -C "+workspace, reader, io.Discard, os.Stderr)
	reader.Close()

	return errors.Join(err, <-done)
}

func (vm *machine) collect(ctx context.Context, client *ssh.Client) error {
	file, err := os.OpenFile(vm.output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}

	copyErr := remote(ctx, client, "COPYFILE_DISABLE=1 /usr/bin/tar -cf - -C "+artifacts+" .", nil, file, os.Stderr)

	err = errors.Join(copyErr, file.Close())
	if err != nil {
		os.Remove(vm.output)
	}

	return err
}

func inside(base, path string) bool {
	rel, err := filepath.Rel(base, path)
	return err == nil && (rel == "." || filepath.IsLocal(rel))
}

func snapshot(ctx context.Context, stream io.Writer, folder, vmPath, cache string) error {
	archive := tar.NewWriter(stream)

	err := filepath.WalkDir(folder, func(path string, item fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if ctx.Err() != nil {
			return ctx.Err()
		}

		if item.IsDir() {
			if strings.EqualFold(item.Name(), ".git") || strings.EqualFold(item.Name(), ".mago") || inside(vmPath, path) || inside(cache, path) || host.Exists(filepath.Join(path, "mago.json")) || host.Exists(filepath.Join(path, "machine.json")) && host.Exists(filepath.Join(path, "tahoe.img")) {
				if path == folder {
					return errors.New("unsafe workspace root")
				}

				return filepath.SkipDir
			}

			if path == folder {
				return nil
			}
		}

		info, err := item.Info()
		if err != nil {
			return err
		}

		if !info.IsDir() && !info.Mode().IsRegular() {
			return fmt.Errorf("refusing workspace link or special file %s", path)
		}

		if strings.EqualFold(item.Name(), ".git") {
			return nil
		}

		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}

		name, err := filepath.Rel(folder, path)
		if err != nil || !filepath.IsLocal(name) {
			return errors.New("invalid source path")
		}

		header.Name = filepath.ToSlash(name)
		header.Uid = 0
		header.Gid = 0
		header.Uname = ""
		header.Gname = ""
		header.Mode &= 0777

		err = archive.WriteHeader(header)
		if err != nil || item.IsDir() {
			return err
		}

		file, err := os.Open(path)
		if err != nil {
			return err
		}

		defer file.Close()

		actual, err := file.Stat()
		if err != nil || !os.SameFile(info, actual) {
			return errors.New("workspace changed during transfer")
		}

		_, err = io.CopyN(archive, transfer.Reader(ctx, file), info.Size())
		return err
	})

	return errors.Join(err, archive.Close())
}
