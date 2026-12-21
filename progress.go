package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/coalaura/plain/minimal"
	"golang.org/x/term"
)

const prefixWidth = 6 // Visible columns in minimal.Subf's prefix.

// Regular messages and live updates share stderr. Erase a live line before
// writing any permanent output, including warnings from the signal handler.
type progressWriter struct {
	out   io.Writer
	line  *minimal.Minimal
	fd    uintptr
	live  bool
	mu    sync.Mutex
	drawn int
}

var progress = newProgressWriter(os.Stderr, os.Stderr.Fd(), minimal.ColorAuto)

func (writer *progressWriter) Fd() uintptr {
	return writer.fd
}

func (writer *progressWriter) Write(data []byte) (int, error) {
	writer.mu.Lock()
	defer writer.mu.Unlock()

	writer.erase()

	return writer.out.Write(data)
}

func (writer *progressWriter) erase() {
	if writer.drawn > 0 {
		io.WriteString(writer.out, "\r"+strings.Repeat(" ", writer.drawn)+"\r")
		writer.drawn = 0
	}
}

func (writer *progressWriter) clear() {
	writer.mu.Lock()
	defer writer.mu.Unlock()

	writer.erase()
}

// Labels come from mago, never from a guest command. Leave the last column
// unused so the console doesn't wrap before the next carriage return.
func (writer *progressWriter) redraw(text string, width int) {
	writer.mu.Lock()
	defer writer.mu.Unlock()

	available := width - 1 - prefixWidth
	if available <= 0 {
		writer.erase()

		return
	}

	body := []rune(text)
	body = body[:min(len(body), available)]

	previous := min(writer.drawn-prefixWidth, available)

	io.WriteString(writer.out, "\r")

	writer.line.Subf("%-*s", max(len(body), previous), string(body))
	writer.drawn = prefixWidth + len(body)
}

func newProgressWriter(out io.Writer, fd uintptr, color minimal.ColorMode) *progressWriter {
	// Live lines already hold the output lock. Send them straight to the
	// same terminal so plain handles color without reentering Write.
	line := minimal.New(minimal.WithTarget(out), minimal.WithColor(color))
	return &progressWriter{out: out, fd: fd, line: line}
}

func updateProgress(text string) {
	if quiet {
		return
	}

	if !progress.live {
		log.Subln(text)

		return
	}

	width, _, err := term.GetSize(int(progress.fd))
	if err != nil || width == 0 {
		width = 80
	}

	progress.redraw(text, width)
}

func reportInterval() time.Duration {
	if progress.live {
		return time.Second
	}

	return 30 * time.Second
}

func heartbeat(label string) func() {
	if quiet {
		return func() {}
	}

	start := time.Now()
	done := make(chan struct{})
	stopped := make(chan struct{})

	go func() {
		defer close(stopped)
		tick := time.NewTicker(reportInterval())
		defer tick.Stop()

		for {
			select {
			case <-done:
				return
			case now := <-tick.C:
				updateProgress(fmt.Sprintf("%s (%s elapsed)", label, now.Sub(start).Round(time.Second)))
			}
		}
	}()

	return func() {
		close(done)
		<-stopped
		progress.clear()
	}
}
