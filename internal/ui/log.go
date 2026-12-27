package ui

import (
	"fmt"
	"io"
	"os"

	"github.com/coalaura/plain/minimal"
	"golang.org/x/term"
)

var (
	Log     = minimal.New(minimal.ToStdErr())
	Quiet   bool
	Verbose bool
)

func Configure(quiet, verbose bool) {
	Quiet = quiet
	Verbose = verbose
	Progress.Live = Interactive() && os.Getenv("TERM") != "dumb"

	var output io.Writer = Progress

	if Quiet {
		output = io.Discard
	}

	Log = minimal.New(minimal.WithTarget(output), minimal.WithErrorTarget(Progress))
}

func Interactive() bool {
	_, inCI := os.LookupEnv("CI")
	return !Quiet && !inCI && term.IsTerminal(int(os.Stderr.Fd()))
}

func Debug(format string, args ...any) {
	if Verbose {
		Log.Subln(fmt.Sprintf(format, args...))
	}
}
