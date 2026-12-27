package arm64

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coalaura/mago/internal/ui"
)

type ackSample struct {
	previous, acked, seconds uint64
	want                     float64
}

func TestASRRecentRate(t *testing.T) {
	now := time.Now()
	window := asrWindow{since: now, size: 300 << 20, acked: 75 << 20}

	early := window.report(now.Add(time.Second), 12346)
	if early != "" {
		t.Fatalf("premature report: %s", early)
	}

	report := func(after time.Duration, want string) {
		t.Helper()

		now = now.Add(after)

		progress := fmt.Sprintf("%d/%d bytes", window.acked, window.size)
		text := window.report(now, 12346)

		if !strings.Contains(text, want) || !strings.Contains(text, progress) {
			t.Fatalf("report %q should contain %q and %q", text, progress, want)
		}
	}

	report(15*time.Second, "5.00 MiB/s, ETA 45s")
	report(15*time.Second, "0.00 MiB/s, ETA waiting for ACK")

	window.acked += 150 << 20
	report(15*time.Second, "10.00 MiB/s, ETA 8s")

	window.acked = window.size
	report(time.Second, "100.00%, 75.00 MiB/s, ETA 0s")
}

func TestASRHostSample(t *testing.T) {
	start := time.Now()
	window := asrWindow{size: 1000 << 20}

	sample := func(elapsed time.Duration, mib uint64, want float64) {
		t.Helper()

		got := window.sample(start.Add(elapsed), mib<<20)
		if got != want {
			t.Fatalf("at %d MiB got %v, want %v", mib, got, want)
		}
	}

	// Both ACKs overshoot the thresholds. Report 72 MiB in eight seconds once.
	sample(0, 0, 0)
	sample(21*time.Second, 11, 0)
	sample(26*time.Second, 59, 0)
	sample(29*time.Second, 83, 9)
	sample(30*time.Second, 92, 0)
	sample(130*time.Second, 1000, 0)
}

func TestRestoreProgressWatchdog(t *testing.T) {
	wasQuiet := ui.Quiet
	ui.Quiet = true

	defer func() {
		ui.Quiet = wasQuiet
	}()

	synctest.Test(t, func(t *testing.T) {
		session := &restoreSession{started: true}
		parent := t.Context()

		ctx, stop := session.monitorInstall(parent)
		defer stop()

		synctest.Wait()

		checkpoint := dict{"MsgType": "CheckpointMsg", "CHECKPOINT_NAME": "restore_system_image"}

		_, err := session.handle(checkpoint)
		if err != nil {
			t.Fatal(err)
		}

		// Keep the install active past the former 12-hour deadline.
		image := &asrImage{monitor: session.monitor, remote: 12346, size: osImageSize}

		for range 38 {
			time.Sleep(20 * time.Minute)

			image.offset += asrChunk
			image.acknowledge(0)

			if ctx.Err() != nil {
				t.Fatal(context.Cause(ctx))
			}
		}

		// Duplicate ACKs, repeated checkpoints and AsyncWait must not reset the timer.
		time.Sleep(20 * time.Minute)

		image.acknowledge(0)

		messages := []dict{checkpoint, {"MsgType": "AsyncWait"}}

		for _, message := range messages {
			_, err = session.handle(message)
			if err != nil {
				t.Fatal(err)
			}
		}

		time.Sleep(11 * time.Minute)
		synctest.Wait()

		cause := context.Cause(ctx)
		if !errors.Is(cause, context.DeadlineExceeded) || parent.Err() != nil {
			t.Fatalf("install cause: %v, parent error: %v", cause, parent.Err())
		}
	})
}

func TestASRPrefetch(t *testing.T) {
	payload := bytes.Repeat([]byte{0x2a}, ipswRangeSize*2+37)
	payload[ipswRangeSize] = 0x13
	payload[ipswRangeSize*2] = 0xb4

	next := make(chan struct{})
	offset := 0
	client := mediaClient()

	client.Transport = restoreTransport(func(req *http.Request) (*http.Response, error) {
		end := min(offset+ipswRangeSize, len(payload))

		span := fmt.Sprintf("%d-%d", offset, end-1)
		if offset >= len(payload) || req.Header.Get("Range") != "bytes="+span {
			return nil, errors.New("unexpected range")
		}

		if offset == ipswRangeSize {
			close(next)
		}

		body := bytes.NewReader(payload[offset:end])
		offset = end

		return &http.Response{
			StatusCode: http.StatusPartialContent,
			Body:       io.NopCloser(body),
			Header:     http.Header{"Content-Range": {fmt.Sprintf("bytes %s/%d", span, ipswSize)}},
		}, nil
	})

	source := &appleExtent{ctx: t.Context(), client: client, end: int64(len(payload))}

	reader := prefetchExtent(source)
	defer reader.close()

	got := make([]byte, len(payload))

	_, err := io.ReadFull(reader, got[:1])
	if err != nil {
		t.Fatal(err)
	}

	select {
	case <-next:
	case <-time.After(5 * time.Second):
		t.Fatal("second range never started")
	}

	_, err = io.ReadFull(reader, got[1:])
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatal("range boundary corruption", err)
	}

	count, err := reader.Read(got[:1])
	if count != 0 || !isBareEOF(err) {
		t.Fatalf("read after payload: got (%d, %v), want (0, EOF)", count, err)
	}
}

func TestASRPrefetchClose(t *testing.T) {
	started := make(chan struct{})
	client := mediaClient()

	client.Transport = restoreTransport(func(req *http.Request) (*http.Response, error) {
		close(started)
		<-req.Context().Done()

		return nil, req.Context().Err()
	})

	reader := prefetchExtent(&appleExtent{ctx: t.Context(), client: client, end: 1})
	<-started
	reader.close()
}

func TestSustainedACKInterval(t *testing.T) {
	samples := [...]ackSample{
		{0, 99, 3, 0},
		{99, 101, 4, 0},
		{101, 949, 45, 0},
		{949, 951, 46, 850.0 / 42},
		{951, 1000, 49, 0},
	}

	var span ackInterval

	start := time.Now()

	for _, sample := range samples {
		now := start.Add(time.Duration(sample.seconds) * time.Second)

		got := span.rate(now, sample.previous<<20, sample.acked<<20, 100<<20, 950<<20)
		if got != sample.want {
			t.Fatalf("after %d MiB got %v, want %v", sample.acked, got, sample.want)
		}
	}
}
