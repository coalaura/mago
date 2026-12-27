package ui

import (
	"fmt"
	"time"
)

type Transfer struct {
	Watchdog      *time.Timer
	Label         string
	Size, Written int64
	Last          time.Time
}

func (transfer *Transfer) Write(data []byte) (int, error) {
	if transfer.Watchdog != nil {
		transfer.Watchdog.Reset(90 * time.Second)
	}

	transfer.Written += int64(len(data))

	gap := ReportInterval()

	if Progress.Live {
		gap = 250 * time.Millisecond
	}

	if time.Since(transfer.Last) >= gap {
		label := fmt.Sprintf("%s  %.1f MiB", transfer.Label, float64(transfer.Written)/(1<<20))

		if transfer.Size > 0 {
			label += fmt.Sprintf("  %.1f%%", 100*float64(transfer.Written)/float64(transfer.Size))
		}

		UpdateProgress(label)

		transfer.Last = time.Now()
	}

	return len(data), nil
}
