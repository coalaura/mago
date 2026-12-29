package arm64

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"howett.net/plist"

	"github.com/coalaura/mago/internal/ui"
)

// PurpleReverseProxy v2. The ramdisk owns both listeners. Unlike DataPort
// replies, the control stream survives across checkpoints and several data
// streams can use the same guest port. Neither counts as a restore asset.
const (
	purplePort       = 1082
	purplePoll       = 0x80 // Private pipe response flag, see usb.rs.
	purpleLimit      = 8
	purplePlistLimit = 64 << 10
)

const (
	beginControl purplePhase = iota
	controlCommands
	helloConnection
	connectionCommands
	pingPlist
	connectTarget
	relayBytes
)

type purplePhase uint8

type purpleProxy struct {
	ctx                       context.Context
	dial                      func(context.Context, string) (net.Conn, error)
	channels                  []*restoreMux
	next                      time.Time
	attempts, online          int
	requests, opened, refused int

	greetings, dials, dialErrors, protocolErrors int

	checkpoints     uint8
	checkpointStage string
	checkpointStart relaySample
	tx, rx          uint64
	stopped         bool
}

type purpleChannel struct {
	owner    *purpleProxy
	phase    purplePhase
	port     uint16
	window   int
	relay    *purpleRelay
	upstream bool
	tx, rx   uint64
	eof      bool
}

type purpleMessage struct {
	ConnPort uint64
	Command  string
}

type purpleEvent struct {
	data      []byte
	written   int
	connected bool
	err       error
}

type purpleRelay struct {
	write  chan []byte
	events chan purpleEvent
	cancel context.CancelFunc
	work   sync.WaitGroup
}

type relaySample struct {
	dials, opened, refused, dialErrors, protocolErrors int
	tx, rx                                             uint64
}

var (
	errPurpleProtocol = errors.New("invalid reverse proxy message")
	errNoPublicIP     = errors.New("no public IPv4 endpoint")
)

var nonPublicIPv4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

func (p *purpleProxy) add(port uint16, phase purplePhase) {
	c := &purpleChannel{owner: p, phase: phase}
	p.channels = append(p.channels, &restoreMux{replyPort: port, purple: c})
}

func (p *purpleProxy) sample() relaySample {
	return relaySample{p.dials, p.opened, p.refused, p.dialErrors, p.protocolErrors, p.tx, p.rx}
}

func (p *purpleProxy) provisionEnd(stage string) {
	if p == nil || p.checkpointStage != stage {
		return
	}

	before := p.checkpointStart
	p.checkpointStage = ""
	ui.Debug("VMApple | certificate relay phase=%s new_dials=%d connected=%d refused=%d dial_errors=%d protocol_errors=%d guest_to_host=%d host_to_guest=%d (all channels during checkpoint)",
		stage, p.dials-before.dials, p.opened-before.opened, p.refused-before.refused, p.dialErrors-before.dialErrors, p.protocolErrors-before.protocolErrors, p.tx-before.tx, p.rx-before.rx)
}

// An erase restore may spend hours transferring the OS before the
// certificate checkpoints. Reserve a fresh attempt at each one, even
// if launchd rejected all the initial probes.
func (p *purpleProxy) provision(stage string) {
	if p == nil {
		return
	}

	p.checkpointStage = stage
	p.checkpointStart = p.sample()

	bit := uint8(1)

	if stage == "create_production_dcrt" {
		bit = 2
	}

	if p.checkpoints&bit == 0 && !p.stopped {
		p.checkpoints |= bit
		p.next = time.Time{}
		p.attempts = 0
	}

	p.report(stage)
}

func (p *purpleProxy) report(stage string) {
	if p == nil {
		return
	}

	ready := slices.ContainsFunc(p.channels, func(m *restoreMux) bool {
		return !m.closed && m.purple.phase == controlCommands
	})

	ui.Debug("VMApple | PurpleReverseProxy %s ready=%t controls_ready=%d requests=%d connected=%d refused=%d guest_to_host=%d host_to_guest=%d greetings=%d dials=%d dial_errors=%d protocol_errors=%d", stage, ready, p.online, p.requests, p.opened, p.refused, p.tx, p.rx, p.greetings, p.dials, p.dialErrors, p.protocolErrors)
}

func (p *purpleProxy) close() {
	for _, m := range p.channels {
		m.purple.stop()
	}

	p.report("summary")
	p.channels = nil
}

func (c *purpleChannel) stop() {
	if c.relay != nil {
		c.relay.cancel()
		c.relay.work.Wait()
	}
}

func (m *restoreMux) purpleHello() error {
	if m.purple.phase == helloConnection {
		m.outgoing = []byte("HelloConn\x00")

		return nil
	}

	m.outgoing = []byte("BeginCtrl\x00")

	return m.purplePlist(dict{"CtrlProtoVersion": uint64(2)})
}

func (m *restoreMux) purplePlist(msg dict) error {
	data, err := plist.Marshal(msg, plist.BinaryFormat)
	if err != nil {
		return err
	}

	m.outgoing = binary.LittleEndian.AppendUint32(m.outgoing, uint32(len(data)))
	m.outgoing = append(m.outgoing, data...)

	return nil
}

// Use a neutral IPv4 bind endpoint. Do not expose host interface details.
func (m *restoreMux) socksReply(code byte) {
	m.outgoing = append(m.outgoing, 5, code, 0, 1, 0, 0, 0, 0, 0, 0)
}

func (m *restoreMux) refuseSOCKS(code byte) {
	c := m.purple
	c.owner.refused++

	if code == 0xff {
		m.outgoing = append(m.outgoing, 5, 0xff)
	} else {
		m.socksReply(code)
	}

	ui.Debug("VMApple | PurpleReverseProxy SOCKS refused local=%d code=%d", m.local, code)
	m.incoming = nil
	c.eof = true
}

// Parse stream boundaries independently of USB transfers. In particular,
// a CONNECT and the first TLS bytes may be in the same transfer.
func (m *restoreMux) purpleInput(data []byte) error {
	c := m.purple
	p := c.owner

	if c.eof {
		return nil
	}

	if len(data)+len(m.incoming) > muxWindow {
		return errPurpleProtocol
	}

	m.incoming = append(m.incoming, data...)

	for len(m.incoming) > 0 {
		if len(m.outgoing) > muxWindow {
			return errPurpleProtocol
		}

		b := m.incoming

		switch c.phase {
		case beginControl, helloConnection, pingPlist:
			if len(b) < 4 {
				return nil
			}

			n := binary.LittleEndian.Uint32(b)
			if n == 0 || n > purplePlistLimit {
				return errPurpleProtocol
			}

			if len(b) < int(n)+4 {
				return nil
			}

			var msg purpleMessage

			_, err := plist.Unmarshal(b[4:4+n], &msg)
			if err != nil {
				return errPurpleProtocol
			}

			m.incoming = b[4+n:]

			switch c.phase {
			case beginControl:
				if msg.ConnPort < 1024 || msg.ConnPort > 65535 || msg.ConnPort == purplePort || msg.ConnPort == restorePort {
					return errPurpleProtocol
				}

				c.port = uint16(msg.ConnPort)
				c.phase = controlCommands
				p.online++
				ui.Debug("VMApple | PurpleReverseProxy control ready version=2 port=%d", c.port)
			case helloConnection:
				if msg.Command != "HelloConn" {
					return errPurpleProtocol
				}

				c.phase = connectionCommands
			case pingPlist:
				if msg.Command != "Ping" {
					return errPurpleProtocol
				}

				err := m.purplePlist(dict{"Pong": true})
				if err != nil {
					return err
				}

				c.phase = connectionCommands
			}
		case controlCommands:
			if len(b) < 4 {
				return nil
			}

			m.incoming = b[4:]

			switch binary.LittleEndian.Uint32(b) {
			case 1:
				if len(p.channels) >= purpleLimit+1 {
					return errPurpleProtocol
				}

				p.requests++
				p.add(c.port, helloConnection)
			case 2:
				p.stopped = true
				c.eof = true

				return nil
			default:
				return errPurpleProtocol
			}
		case connectionCommands:
			if len(b) < 2 {
				return nil
			}

			if binary.LittleEndian.Uint16(b) == 0xbbaa {
				m.incoming = b[2:]
				c.phase = pingPlist

				continue
			}

			// RFC 1928 section 3. The 05 01 00 greeting and the start of
			// CONNECT look identical. Only the protocol phase distinguishes them.
			if b[0] != 5 || b[1] == 0 {
				return errPurpleProtocol
			}

			end := 2 + int(b[1])
			if len(b) < end {
				return nil
			}

			if !slices.Contains(b[2:end], byte(0)) {
				m.refuseSOCKS(0xff)

				return nil
			}

			m.incoming = b[end:]
			m.outgoing = append(m.outgoing, 5, 0)
			c.phase = connectTarget
			p.greetings++
			ui.Debug("VMApple | PurpleReverseProxy SOCKS greeting accepted local=%d methods=%d", m.local, b[1])
		case connectTarget:
			if len(b) < 4 {
				return nil
			}

			if b[0] != 5 || b[2] != 0 {
				return errPurpleProtocol
			}

			if b[1] != 1 {
				m.refuseSOCKS(7)

				return nil
			}

			if b[3] != 3 {
				m.refuseSOCKS(8)

				return nil
			}

			if len(b) < 5 {
				return nil
			}

			end := 5 + int(b[4])
			if len(b) < end+2 {
				return nil
			}

			rawHost := strings.TrimSuffix(string(b[5:end]), ".")
			host := strings.ToLower(rawHost)
			port := binary.BigEndian.Uint16(b[end:])

			if port != 443 || !asciiHost(rawHost) || !appleRestoreHost(host) {
				ui.Debug("VMApple | PurpleReverseProxy destination outside Apple HTTPS scope")
				m.refuseSOCKS(2)

				return nil
			}

			m.incoming = b[end+2:]
			c.phase = relayBytes
			p.dials++
			ui.Debug("VMApple | PurpleReverseProxy SOCKS CONNECT local=%d ucrt_endpoint=%t", m.local, host == "tbsc.apple.com")

			// Keep polling while the dial is pending. Only send REP=0 once
			// the host connection actually exists, before any upstream bytes.
			c.relay = startPurpleRelay(p.ctx, p.dial, host)
		case relayBytes:
			select {
			case c.relay.write <- b:
				m.incoming = nil // ownership moves to the writer
			default:
				return errors.New("reverse proxy write queue full")
			}
		}
	}

	return nil
}

func (m *restoreMux) purpleRead() {
	c := m.purple
	if c.relay == nil || c.eof {
		return
	}

	for len(m.outgoing) < muxWindow-muxChunk {
		select {
		case e := <-c.relay.events:
			if e.connected {
				c.owner.opened++
				c.upstream = true
				m.socksReply(0)
				ui.Debug("VMApple | PurpleReverseProxy HTTPS connected local=%d", m.local)
			}

			c.tx += uint64(e.written)
			c.rx += uint64(len(e.data))
			c.owner.tx += uint64(e.written)
			c.owner.rx += uint64(len(e.data))
			m.outgoing = append(m.outgoing, e.data...)

			if e.err != nil {
				c.eof = true

				if !c.upstream {
					c.owner.dialErrors++
					code := byte(1)

					var dns *net.DNSError

					switch {
					case errors.As(e.err, &dns):
						code = 4
					case errors.Is(e.err, context.DeadlineExceeded):
						code = 4
					case errors.Is(e.err, errNoPublicIP):
						code = 2
					}

					m.socksReply(code)
					ui.Debug("VMApple | PurpleReverseProxy dial failed local=%d code=%d", m.local, code)
				} else if !errors.Is(e.err, io.EOF) {
					var netErr net.Error

					timeout := errors.As(e.err, &netErr) && netErr.Timeout()
					ui.Debug("VMApple | PurpleReverseProxy relay failed local=%d timeout=%t", m.local, timeout)
				}

				return
			}
		default:
			return
		}
	}
}

// Keep all mux sequence and window state on serveRestore's goroutine.
// Poll only while a host socket can produce unsolicited bytes.
func (p *purpleProxy) polling() bool {
	if p == nil {
		return false
	}

	for _, m := range p.channels {
		if m.purple.relay != nil && !m.purple.eof {
			return true
		}
	}

	return false
}

func (p *purpleProxy) lookup(local uint16) *restoreMux {
	if p != nil && local != 0 {
		for _, m := range p.channels {
			if m.local == local {
				return m
			}
		}
	}

	return nil
}

func (link *restoreLink) exchange(frame []byte, s *restoreSession) ([][]byte, error) {
	packets, err := link.receive(frame, s)
	p := s.purple

	if err != nil || p == nil || !s.started || s.finished {
		return packets, err
	}

	now := time.Now()

	hasControl := slices.ContainsFunc(p.channels, func(m *restoreMux) bool {
		return m.replyPort == purplePort
	})

	if !p.stopped && p.attempts < 16 && !now.Before(p.next) && !hasControl {
		p.attempts++
		p.add(purplePort, beginControl)
	}

	for i := 0; i < len(p.channels); {
		m := p.channels[i]
		c := m.purple

		if m.closed {
			if m.replyPort != purplePort {
				ui.Debug("VMApple | PurpleReverseProxy closed local=%d phase=%d upstream=%t guest_to_host=%d host_to_guest=%d buffered=%d", m.local, c.phase, c.upstream, c.tx, c.rx, len(m.incoming))
			}

			c.stop()

			if m.replyPort == purplePort {
				p.next = now.Add(2 * time.Second)
				ui.Debug("VMApple | PurpleReverseProxy control closed attempt=%d ready=%t shutdown=%t", p.attempts, c.phase == controlCommands, p.stopped)
			}

			link.recent[link.nextSlot] = closedPort{local: m.local, remote: m.replyPort, sent: m.sent, received: m.received}
			link.nextSlot = (link.nextSlot + 1) % len(link.recent)
			p.channels = slices.Delete(p.channels, i, i+1)

			continue
		}

		if len(packets) == muxBatchSize {
			break
		}

		if m.local == 0 {
			packets, err = link.open(m, packets, s)
			if err != nil {
				return nil, err
			}
		} else if m.connected {
			m.purpleRead()
			m.tx = link.control.tx
			m.rx = link.control.rx

			for len(packets) < muxBatchSize {
				size := min(len(m.outgoing), muxChunk, c.window-int(m.sent-m.acknowledged))
				if size <= 0 {
					break
				}

				packets = append(packets, m.packet(muxACK, m.outgoing[:size]))
				m.outgoing = m.outgoing[size:]
			}

			if c.eof && m.streamDrained() && len(packets) < muxBatchSize {
				packets = append(packets, m.packet(muxRST, nil))
				m.closed = true
			}

			link.control.tx = m.tx

			if m.closed {
				continue
			}
		}

		i++
	}

	return packets, nil
}

func asciiHost(host string) bool {
	for i := range len(host) {
		if host[i] >= 128 {
			return false
		}
	}

	return true
}

func appleRestoreHost(name string) bool {
	if len(name) > 253 || !strings.HasSuffix(name, ".apple.com") {
		return false
	}

	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}

		for _, ch := range label {
			if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' {
				return false
			}
		}
	}

	return true
}

func publicRestoreIP(ip netip.Addr) bool {
	return ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !slices.ContainsFunc(nonPublicIPv4, func(prefix netip.Prefix) bool {
		return prefix.Contains(ip)
	})
}

// Resolve once and connect to the checked address. No host listener,
// ambient HTTP proxy, TLS termination, or guest-supplied arbitrary port.
func dialPurple(ctx context.Context, host string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host)
	if err != nil {
		return nil, err
	}

	d := net.Dialer{Timeout: 5 * time.Second}
	lastErr := errNoPublicIP

	for _, ip := range ips {
		if !publicRestoreIP(ip.Unmap()) {
			continue
		}

		conn, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(ip.Unmap().String(), "443"))
		if err == nil {
			return conn, nil
		}

		lastErr = err
	}

	return nil, lastErr
}

func startPurpleRelay(parent context.Context, dial func(context.Context, string) (net.Conn, error), host string) *purpleRelay {
	ctx, cancel := context.WithCancel(parent)
	r := &purpleRelay{write: make(chan []byte, 16), events: make(chan purpleEvent, 16), cancel: cancel}

	post := func(e purpleEvent) bool {
		select {
		case r.events <- e:
			return true
		case <-ctx.Done():
			return false
		}
	}

	r.work.Go(func() {
		conn, err := dial(ctx, host)
		if err != nil {
			post(purpleEvent{err: err})

			return
		}

		defer conn.Close()

		stop := context.AfterFunc(ctx, func() {
			conn.Close()
		})

		defer stop()

		if !post(purpleEvent{connected: true}) {
			return
		}

		r.work.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case data := <-r.write:
					conn.SetWriteDeadline(time.Now().Add(30 * time.Second))

					n, err := conn.Write(data)
					if !post(purpleEvent{written: n, err: err}) || err != nil {
						return
					}
				}
			}
		})

		for {
			buf := make([]byte, muxChunk)
			conn.SetReadDeadline(time.Now().Add(90 * time.Second))

			n, err := conn.Read(buf)
			if !post(purpleEvent{data: buf[:n], err: err}) || err != nil {
				return
			}
		}
	})

	return r
}
