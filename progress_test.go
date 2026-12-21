package main

import (
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/coalaura/plain/minimal"
)

func TestRedraw(t *testing.T) {
	var buf bytes.Buffer

	writer := newProgressWriter(&buf, ^uintptr(0), minimal.ColorNever)
	writer.redraw("abcdefgh", 11)
	writer.redraw("ok", 11)

	got := buf.String()
	if got != "\r   -> abcd\r   -> ok  " {
		t.Fatalf("unexpected redraw %q", got)
	}

	buf.Reset()
	io.WriteString(writer, "Stopped\n")
	writer.clear()

	got = buf.String()
	if got != "\r        \rStopped\n" {
		t.Fatalf("message did not replace progress: %q", got)
	}
}

func TestDownloadOutput(t *testing.T) {
	previous := progress
	logger := log
	silent := quiet

	t.Cleanup(func() {
		progress = previous
		log = logger
		quiet = silent
	})

	var out bytes.Buffer

	progress = newProgressWriter(&out, ^uintptr(0), minimal.ColorNever)
	log = minimal.New(minimal.WithTarget(progress), minimal.WithErrorTarget(progress), minimal.WithColor(minimal.ColorNever))
	quiet = false

	transfer := &downloadProgress{label: "Downloading", size: 100, written: 20}
	transfer.Write(make([]byte, 30))
	transfer.Write(make([]byte, 10))

	got := out.String()
	if strings.Contains(got, "\r") || strings.Count(got, "\n") != 1 || !strings.Contains(got, "50.0%") {
		t.Fatalf("redirected progress: %q", got)
	}

	out.Reset()

	progress.live = true

	transfer.last = time.Time{}
	transfer.Write(make([]byte, 10))
	transfer.last = time.Time{}
	transfer.Write(make([]byte, 30))

	log.Successln("Verified")

	got = out.String()
	if strings.Count(got, "\n") != 1 || !strings.Contains(got, "70.0%") || !strings.Contains(got, "100.0%") || !strings.Contains(got, "\r:: Verified\n") {
		t.Fatalf("terminal progress: %q", got)
	}

	out.Reset()

	quiet = true

	updateProgress("suppressed")

	if out.Len() != 0 {
		t.Fatal("progress in quiet mode")
	}
}

func TestLiveLineMatchesPlain(t *testing.T) {
	modes := []minimal.ColorMode{minimal.ColorNever, minimal.ColorAlways}

	for _, mode := range modes {
		var (
			output    bytes.Buffer
			reference bytes.Buffer
		)

		writer := newProgressWriter(&output, ^uintptr(0), mode)

		normal := minimal.New(minimal.WithTarget(&reference), minimal.WithColor(mode))
		normal.Subf("%s", "50.0%")

		writer.redraw("50.0% -- more", 12)

		got := output.String()
		want := "\r" + reference.String()

		if got != want {
			t.Fatalf("redraw style mismatch: got %q, want %q", got, want)
		}

		output.Reset()

		writer.redraw("ok", 12)
		writer.clear()

		if !strings.HasSuffix(output.String(), "\r        \r") {
			t.Fatalf("wrong visible width: %q", output.String())
		}

		output.Reset()

		writer.redraw("ok", 7)

		if output.Len() != 0 {
			t.Fatal("wrapped narrow terminal")
		}
	}
}
