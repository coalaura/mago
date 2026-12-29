package arm64

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"howett.net/plist"
)

type purpleRejection struct {
	input []byte
	code  byte
}

func TestPurpleMuxRelay(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	defer client.Close()

	p := &purpleProxy{ctx: t.Context(), dial: func(ctx context.Context, host string) (net.Conn, error) {
		if host != "albert.apple.com" {
			t.Errorf("unexpected destination %q", host)
		}

		return client, nil
	}}

	defer p.close()
	s := &restoreSession{started: true, purple: p}
	link := restoreLink{nextPort: restoreLocal}

	var seq uint16

	exchange := func(m *restoreMux, flags byte, data []byte) [][]byte {
		t.Helper()

		var frame []byte

		if m != nil {
			peer := restoreMux{local: m.replyPort, replyPort: m.local, sent: m.received, received: m.sent}
			frame = peer.packet(flags, data)
			binary.BigEndian.PutUint32(frame[8:], muxDevice)
		}

		packets, err := link.exchange(frame, s)
		if err != nil {
			t.Fatal(err)
		}

		for _, pkt := range packets {
			if binary.BigEndian.Uint16(pkt[12:]) != seq {
				t.Fatal("mux sequence gap")
			}

			seq++
		}

		return packets
	}

	msg := func(d dict) []byte {
		payload, err := plist.Marshal(d, plist.BinaryFormat)
		if err != nil {
			t.Fatal(err)
		}

		return append(binary.LittleEndian.AppendUint32(nil, uint32(len(payload))), payload...)
	}

	packets := exchange(nil, 0, nil)
	if len(packets) != 1 || packets[0][29] != muxSYN {
		t.Fatal("no control SYN")
	}

	ctrl := p.channels[0]

	hello := exchange(ctrl, muxSYN|muxACK, nil)[1][muxHeader:]
	if !bytes.Equal(hello, append([]byte("BeginCtrl\x00"), msg(dict{"CtrlProtoVersion": uint64(2)})...)) {
		t.Fatal("control greeting")
	}

	cmd := append(msg(dict{"ConnPort": uint64(49157)}), 1, 0, 0, 0, 1, 0, 0, 0)

	for _, v := range cmd {
		exchange(ctrl, muxACK, []byte{v})
	}

	if p.online != 1 || len(p.channels) != 3 || len(s.services) != 0 {
		t.Fatal("unexpected service counts")
	}

	ch := p.channels[1]
	if ch.local == p.channels[2].local || ch.replyPort != 49157 {
		t.Fatal("port sharing")
	}

	if string(exchange(ch, muxSYN|muxACK, nil)[1][muxHeader:]) != "HelloConn\x00" {
		t.Fatal("data greeting")
	}

	ping := append(msg(dict{"Command": "HelloConn"}), 0xaa, 0xbb)
	ping = append(ping, msg(dict{"Command": "Ping"})...)

	if !bytes.Equal(exchange(ch, muxACK, ping)[0][muxHeader:], msg(dict{"Pong": true})) {
		t.Fatal("ping")
	}

	// A real SOCKS client waits for method selection before sending CONNECT.
	greeting := exchange(ch, muxACK, []byte{5, 1, 0})
	if len(greeting) != 1 || !bytes.Equal(greeting[0][muxHeader:], []byte{5, 0}) || p.polling() {
		t.Fatal("missing standalone method selection")
	}

	exchange(ch, muxACK, []byte{5, 1, 0, 3})
	addr := append([]byte{16}, "albert.apple.com"...)
	addr = append(addr, 1, 187)
	reply := exchange(ch, muxACK, append(addr, []byte("hello")...))
	deadline := time.Now().Add(2 * time.Second)

	// The dial can complete in the same batch as a bare USBMux ACK.
	for len(reply) == 0 || len(reply[len(reply)-1]) == muxHeader {
		if time.Now().After(deadline) {
			t.Fatal("missing CONNECT response")
		}

		reply = exchange(nil, 0, nil)
		time.Sleep(time.Millisecond)
	}

	if !bytes.Equal(reply[len(reply)-1][muxHeader:], []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}) || !p.polling() {
		t.Fatal("connect reply")
	}

	server.SetDeadline(time.Now().Add(2 * time.Second))

	var got [5]byte

	_, err := io.ReadFull(server, got[:])
	if err != nil || string(got[:]) != "hello" {
		t.Fatal(err, got)
	}

	_, err = server.Write([]byte("world"))
	if err != nil {
		t.Fatal(err)
	}

	end := time.Now().Add(2 * time.Second)

	for {
		packets := exchange(nil, 0, nil)
		if len(packets) > 0 {
			if string(packets[0][muxHeader:]) != "world" {
				t.Fatal("bad relay")
			}

			break
		}

		if time.Now().After(end) {
			t.Fatal("idle poll failed")
		}

		time.Sleep(time.Millisecond)
	}

	for p.tx == 0 && time.Now().Before(end) {
		exchange(nil, 0, nil)
		time.Sleep(time.Millisecond)
	}

	if p.opened != 1 || p.tx != 5 || p.rx != 5 {
		t.Fatal("missing traffic counters")
	}

	exchange(ch, muxRST, nil)

	if p.polling() {
		t.Fatal("leaked relay")
	}

	exchange(ctrl, muxACK, []byte{2, 0, 0, 0})

	if !p.stopped {
		t.Fatal("shutdown ignored")
	}
}

func TestPurpleScope(t *testing.T) {
	hosts := []string{"apple.com.example.org", "notapple.com", "127.0.0.1", "bad:port.apple.com", "x..apple.com", "a\x00.apple.com"}

	for _, host := range hosts {
		if appleRestoreHost(host) {
			t.Fatal(host)
		}
	}

	addresses := []string{"0.0.0.0", "10.0.0.1", "100.64.1.1", "127.0.0.1", "169.254.169.254", "192.168.0.1", "198.18.1.1", "::1", "224.0.0.1"}

	for _, raw := range addresses {
		if publicRestoreIP(netip.MustParseAddr(raw)) {
			t.Fatal(raw)
		}
	}

	if !publicRestoreIP(netip.MustParseAddr("17.0.0.1")) {
		t.Fatal("public IPv4 rejected")
	}

	p := &purpleProxy{}
	p.add(49157, connectTarget)

	request := append([]byte{5, 1, 0, 3, 16}, "albert.apple.com"...)
	request = append(request, 0, 80)
	channel := p.channels[0]

	err := channel.purpleInput(request)
	if err != nil || p.refused != 1 || !channel.purple.eof || len(channel.outgoing) < 2 || channel.outgoing[1] != 2 {
		t.Fatal("port 80 accepted")
	}

	p.add(purplePort, beginControl)

	if p.channels[1].purpleInput([]byte{0, 0, 2, 0}) == nil {
		t.Fatal("oversized plist accepted")
	}
}

func TestPurpleControlRetry(t *testing.T) {
	p := &purpleProxy{ctx: t.Context()}
	s := &restoreSession{purple: p}
	link := restoreLink{nextPort: restoreLocal}
	link.exchange(nil, s)

	if len(p.channels) != 0 {
		t.Fatal("proxy during probe")
	}

	s.started = true
	link.exchange(nil, s)
	m := p.channels[0]
	peer := restoreMux{local: purplePort, replyPort: m.local}
	pkt := peer.packet(muxRST, nil)
	binary.BigEndian.PutUint32(pkt[8:], muxDevice)

	_, err := link.exchange(pkt, s)
	if err != nil || len(p.channels) > 0 {
		t.Fatal("refusal must be isolated", err)
	}

	p.next = time.Time{}
	link.exchange(nil, s)

	if p.attempts != 2 || p.channels[0].local == m.local {
		t.Fatal("control retry")
	}
}

func TestPurpleLateProvisioning(t *testing.T) {
	p := &purpleProxy{ctx: t.Context(), attempts: 16, next: time.Now().Add(time.Hour)}

	s := &restoreSession{started: true, purple: p}
	link := restoreLink{nextPort: restoreLocal}

	packets, err := link.exchange(nil, s)
	if err != nil || len(packets) != 0 {
		t.Fatal("unbounded retry")
	}

	_, err = s.handle(dict{"MsgType": "CheckpointMsg", "CHECKPOINT_NAME": "create_production_ucrt", "CHECKPOINT_COMPLETE": false})
	if err != nil {
		t.Fatal(err)
	}

	packets, err = link.exchange(nil, s)
	if err != nil || len(packets) != 1 || packets[0][29] != muxSYN {
		t.Fatal("no checkpoint retry", err)
	}

	s.finished = true

	link.control.connected = true
	if !link.control.finalAcknowledged(s) {
		t.Fatal("proxy blocked restored final status")
	}
}

func TestPurpleCancelDuringDial(t *testing.T) {
	entered := make(chan struct{})

	dial := func(ctx context.Context, _ string) (net.Conn, error) {
		close(entered)
		<-ctx.Done()

		return nil, ctx.Err()
	}

	p := &purpleProxy{ctx: t.Context(), dial: dial}
	p.add(49157, connectTarget)

	addr := append(append([]byte{5, 1, 0, 3, 16}, "albert.apple.com"...), 1, 187)

	err := p.channels[0].purpleInput(addr)
	if err != nil {
		t.Fatal(err)
	}

	<-entered
	done := make(chan struct{})

	go func() {
		p.close()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("relay hung during shutdown")
	}
}

func TestPurpleNegotiationBoundaries(t *testing.T) {
	// Split the handshake at every byte, including coalesced greeting and CONNECT.
	request := append([]byte{5, 2, 2, 0, 5, 1, 0, 3, 14}, "tbsc.apple.com"...)
	request = append(request, 1, 187)

	for split := 0; split <= len(request); split++ {
		dial := func(_ context.Context, host string) (net.Conn, error) {
			if host != "tbsc.apple.com" {
				t.Errorf("unexpected host %q", host)
			}

			return nil, &net.DNSError{IsNotFound: true}
		}

		proxy := &purpleProxy{ctx: t.Context(), dial: dial}
		proxy.add(49157, connectionCommands)
		channel := proxy.channels[0]

		parts := [...][]byte{request[:split], request[split:]}

		for _, part := range parts {
			err := channel.purpleInput(part)
			if err != nil {
				t.Fatalf("split %d: %v", split, err)
			}
		}

		if !bytes.Equal(channel.outgoing, []byte{5, 0}) || !proxy.polling() {
			t.Fatal("premature success", split)
		}

		channel.purple.relay.work.Wait()
		channel.purpleRead()

		replyMatches := bytes.Equal(channel.outgoing, []byte{5, 0, 5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
		countsMatch := proxy.dialErrors == 1 && proxy.opened == 0 && proxy.dials == 1 && proxy.greetings == 1

		if !replyMatches || !countsMatch || proxy.polling() {
			t.Fatal(split, channel.outgoing)
		}

		proxy.close()
	}
}

func TestPurpleRejectedHandshake(t *testing.T) {
	cases := [...]purpleRejection{
		{input: []byte{5, 1, 2}, code: 255},
		{input: []byte{5, 1, 0, 5, 2, 0, 3}, code: 7},
		{input: []byte{5, 1, 0, 5, 1, 0, 1}, code: 8},
		{input: []byte{5, 1, 0, 5, 1, 0, 3, 0, 1, 187}, code: 2},
	}

	for _, testCase := range cases {
		proxy := &purpleProxy{}
		proxy.add(49157, connectionCommands)
		channel := proxy.channels[0]

		err := channel.purpleInput(testCase.input)
		if err != nil {
			t.Fatal(err)
		}

		want := []byte{5, 0, 5, testCase.code, 0, 1, 0, 0, 0, 0, 0, 0}

		if testCase.code == 255 {
			want = []byte{5, 255}
		}

		if !channel.purple.eof || proxy.dials != 0 || proxy.refused != 1 || !bytes.Equal(channel.outgoing, want) {
			t.Fatal(channel.outgoing)
		}
	}
}
