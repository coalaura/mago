package arm64

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/coalaura/mago/internal/ui"
)

const (
	restoreIdleLimit  = 30 * time.Minute
	asrReportInterval = 15 * time.Second
)

// The watchdog runs independently of blocking control and HTTP reads.
// Only the transport accesses the session; the watchdog uses snapshots.
type restoreMonitor struct {
	mu      sync.Mutex
	last    time.Time
	streams map[uint16]*asrWindow
}

type asrWindow struct {
	since, started        time.Time
	early, sustained      ackInterval
	previous, acked, size uint64
}

type ackInterval struct {
	start time.Time
	bytes uint64
}

// Use actual ACK boundaries, including any overshoot, independently of
// the 15-second display. Report each interval at most once.
func (span *ackInterval) rate(now time.Time, previous, acked, start, end uint64) float64 {
	if previous < start && acked >= start {
		span.start = now
		span.bytes = acked
	}

	if previous < end && acked >= end && !span.start.IsZero() && now.After(span.start) {
		return float64(acked-span.bytes) / (1 << 20) / now.Sub(span.start).Seconds()
	}

	return 0
}

func (window *asrWindow) sample(now time.Time, acked uint64) float64 {
	previous := window.acked
	window.acked = acked

	return window.early.rate(now, previous, acked, window.size/100, window.size*8/100)
}

func (window *asrWindow) report(now time.Time, port uint16) string {
	elapsed := now.Sub(window.since)
	done := window.acked == window.size

	if !done && elapsed < asrReportInterval {
		return ""
	}

	delta := window.acked - window.previous
	speed := float64(delta) / max(elapsed.Seconds(), 0.001)
	eta := "waiting for ACK"

	switch {
	case done:
		eta = "0s"
	case delta != 0:
		seconds := float64(window.size-window.acked) / speed
		eta = (time.Duration(seconds+0.5) * time.Second).String()
	}

	window.since = now
	window.previous = window.acked

	ackedMiB := float64(window.acked) / (1 << 20)
	sizeMiB := float64(window.size) / (1 << 20)
	percent := 100 * float64(window.acked) / float64(window.size)

	return fmt.Sprintf("ASR acknowledged %d/%d bytes (%.2f/%.0f MiB, %.2f%%, %.2f MiB/s, ETA %s, port=%d)", window.acked, window.size, ackedMiB, sizeMiB, percent, speed/(1<<20), eta, port)
}

func (monitor *restoreMonitor) advance() {
	if monitor == nil {
		return
	}

	monitor.mu.Lock()
	monitor.last = time.Now()
	monitor.mu.Unlock()
}

func (monitor *restoreMonitor) payload(port uint16, size, acked uint64) {
	if monitor == nil {
		return
	}

	monitor.mu.Lock()
	defer monitor.mu.Unlock()

	now := time.Now()

	window := monitor.streams[port]
	if window == nil {
		window = &asrWindow{since: now, started: now, size: size}
		monitor.streams[port] = window
	} else if acked <= window.acked {
		return
	}

	monitor.last = now

	sustained := window.sustained.rate(now, window.acked, acked, size/10, size*95/100)
	if sustained > 0 {
		ui.Debug("VMApple | ASR 10-95%% host ACK average %.2f MiB/s (port=%d)", sustained, port)
	}

	speed := window.sample(now, acked)
	if speed > 0 {
		ui.Debug("VMApple | ASR 1-8%% host ACK average %.2f MiB/s (port=%d)", speed, port)
	}

	if acked != size {
		return
	}

	if !ui.Quiet {
		ui.Log.Subln(window.report(now, port))
	}

	elapsed := now.Sub(window.started)
	if elapsed > 0 {
		average := float64(size) / (1 << 20) / elapsed.Seconds()

		ui.Debug("VMApple | ASR full payload host ACK average %.2f MiB/s in %s (port=%d)", average, elapsed.Round(time.Millisecond), port)
	}

	delete(monitor.streams, port)
}

func (monitor *restoreMonitor) tick(now time.Time) bool {
	monitor.mu.Lock()
	defer monitor.mu.Unlock()

	if !ui.Quiet {
		for port, window := range monitor.streams {
			message := window.report(now, port)
			if message != "" {
				ui.Log.Subln(message)
			}
		}
	}

	return now.Sub(monitor.last) >= restoreIdleLimit
}

func (session *restoreSession) monitorInstall(parent context.Context) (context.Context, func()) {
	monitor := &restoreMonitor{
		last:    time.Now(),
		streams: make(map[uint16]*asrWindow),
	}

	session.monitor = monitor

	ctx, cancel := context.WithCancelCause(parent)
	done := make(chan struct{})

	go func() {
		defer close(done)

		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				if monitor.tick(now) {
					cancel(fmt.Errorf("no restore progress for %s: %w", restoreIdleLimit, context.DeadlineExceeded))

					return
				}
			}
		}
	}()

	return ctx, func() {
		cancel(nil)
		<-done
	}
}
