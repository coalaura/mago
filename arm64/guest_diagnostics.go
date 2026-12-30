package arm64

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// Snapshot counters from one disk boot. Accept only known fields. In
// particular, never forward filenames, process arguments or socket data.
type guestDiagnostics struct {
	pending, socket, lifecycle, pvg, frame     bool
	repeats, resets, wrong, slow               uint64
	clear, timeout, refused, reset, other      uint64
	reaped, signaled, reboots                  uint64
	requested, negotiated, efi, pngs, channels uint64
	fifo, ring, guestOff, hostStop, flushed    bool
	backend                                    string
}

func (d *guestDiagnostics) observe(line []byte) {
	if len(line) > 512 || !bytes.HasPrefix(line, []byte("VMApple | ")) {
		return
	}

	line = line[len("VMApple | "):]

	var (
		a uint64
		b uint64
		c uint64
		e uint64
		f uint64
		x bool
		y bool
	)

	switch {
	case bytes.HasPrefix(line, []byte("TCP pending ")):
		_, err := fmt.Sscanf(string(line), "TCP pending repeat_after_reply=%d guest_rst=%d wrong_ack=%d first_reply_ge_1s=%d", &a, &b, &c, &e)
		if err == nil {
			d.pending = true
			d.repeats = a
			d.resets = b
			d.wrong = c
			d.slow = e
		}
	case bytes.HasPrefix(line, []byte("guest SO_ERROR ")):
		_, err := fmt.Sscanf(string(line), "guest SO_ERROR clear=%d timeout=%d refused=%d reset=%d other=%d", &a, &b, &c, &e, &f)
		if err == nil {
			d.socket = true
			d.clear = a
			d.timeout = b
			d.refused = c
			d.reset = e
			d.other = f
		}
	case bytes.HasPrefix(line, []byte("guest lifecycle ")):
		_, err := fmt.Sscanf(string(line), "guest lifecycle window_reaped=%d window_signaled=%d reboot_requests=%d", &a, &b, &c)
		if err == nil {
			d.lifecycle = true
			d.reaped = a
			d.signaled = b
			d.reboots = c
		}
	case bytes.HasPrefix(line, []byte("PVG requested=")):
		_, err := fmt.Sscanf(string(line), "PVG requested=%d negotiated=%d fifo_requested=%t iosurface_ring=%t efi_writes=%d", &a, &b, &x, &y, &c)
		if err == nil {
			d.pvg = true
			d.requested = a
			d.negotiated = b
			d.fifo = x
			d.ring = y
			d.efi = c
		}
	case bytes.HasPrefix(line, []byte("framebuffer summary ")):
		var backend string

		_, err := fmt.Sscanf(string(line), "framebuffer summary pngs=%d gfx_accesses=%d iosurface_accesses=%d display_backend=%s pvg_channels=%d", &a, &b, &c, &backend, &e)
		if err == nil {
			switch backend {
			case "EFI", "PE_Video", "boot_args", "unavailable":
				d.frame = true
				d.backend = backend
				d.pngs = a
				d.channels = e
			}
		}
	case bytes.HasPrefix(line, []byte("guest powered off, both disks flushed")):
		d.guestOff = true
		d.flushed = true
	case bytes.HasPrefix(line, []byte("host stopped VP")):
		d.hostStop = true
		d.flushed = bytes.Contains(line, []byte("both disks flushed"))
	}
}

func (d guestDiagnostics) report(w io.Writer) {
	if d.pending {
		fmt.Fprintf(w, "VMApple | TCP pending repeat_after_reply=%d guest_rst=%d wrong_ack=%d first_reply_ge_1s=%d\n", d.repeats, d.resets, d.wrong, d.slow)
	}

	if d.socket {
		fmt.Fprintf(w, "VMApple | guest SO_ERROR clear=%d timeout=%d refused=%d reset=%d other=%d (all sockets)\n", d.clear, d.timeout, d.refused, d.reset, d.other)
	}

	if d.lifecycle {
		fmt.Fprintf(w, "VMApple | guest lifecycle window_reaped=%d window_signaled=%d reboot_requests=%d\n", d.reaped, d.signaled, d.reboots)
	}

	if d.pvg {
		fmt.Fprintf(w, "VMApple | PVG requested=%d negotiated=%d fifo_requested=%t iosurface_ring=%t efi_writes=%d\n", d.requested, d.negotiated, d.fifo, d.ring, d.efi)
	}

	if d.frame {
		fmt.Fprintf(w, "VMApple | display backend=%s pngs=%d pvg_channels=%d (capture only)\n", d.backend, d.pngs, d.channels)
	}

	if d.guestOff || d.hostStop {
		fmt.Fprintf(w, "VMApple | shutdown evidence guest_off=%t host_stop=%t flushed=%t\n", d.guestOff, d.hostStop, d.flushed)
	}
}

// Generated after the command's pipes have drained and the child has
// closed both images. Keep this file independent of the raw serial log.
func (opts Options) saveGuestReport(capture string, b *bootEvidence, t *provisioningTrace) error {
	var buf bytes.Buffer

	fmt.Fprintf(&buf, "VMApple | disk session disposable=%t recovery_probe=%t\n", opts.disposable(), opts.ProbeRecovery)
	b.report(opts.bootEvidence, &buf)

	if t != nil {
		t.summary(&buf)
	}

	s := opts.session
	if s != nil {
		if s.checked && s.err == nil {
			same := s.before.bank.volume == s.after.bank.volume
			fmt.Fprintf(&buf, "VMApple | policy transition normal_before=%t normal_after=%t paired_after=%t same_volume=%t\n", s.before.normalFile, s.after.normalFile, s.after.pairFiles, same)
			fmt.Fprintf(&buf, "VMApple | policy trial_ready=%t (metadata only)\n", s.verifyReady() == nil)
		} else {
			fmt.Fprintln(&buf, "VMApple | policy transition unavailable")
		}
	}

	f, err := os.OpenFile(filepath.Join(capture, "provisioning.txt"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}

	_, err = buf.WriteTo(f)
	closeErr := f.Close()

	if err != nil {
		return err
	}

	return closeErr
}
