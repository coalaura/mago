package arm64

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"

	"howett.net/plist"

	"github.com/coalaura/mago/internal/ui"
)

// The OpenVMM child owns the USB endpoints. It yields one bulk IN transfer,
// then accepts a batch of OUT transfers before resuming the VP.
// Keep restore traffic private to these pipes, including on Windows.
const (
	endSession    = 255
	confirmWrites = 254
	muxHost       = 0xfeedface
	muxDevice     = 0xfaceface
	muxHeader     = 36
	muxLimit      = 1 << 20
	muxChunk      = 12 << 10
	muxWindow     = 128 << 10
	muxTCP        = 6
	muxSYN        = 2
	muxFIN        = 1
	muxRST        = 4
	muxPSH        = 8
	muxACK        = 16
	restorePort   = 62078
	restoreLocal  = 49152
	plistLimit    = 8 << 20

	// Fit a 128 KiB ASR window in nine frames. Leave room for the mux
	// header and a short final USB packet within each 16 KiB OUT transfer.
	muxASRChunk = 15 << 10

	firmwareLogInterval = 512 << 10

	// Reserve one extra transfer for a short ASR tail or an ACK.
	// Keep in sync with MAX_TRANSFERS in usb.rs.
	muxBatchSize = (muxWindow+muxChunk-1)/muxChunk + 1

	// Bound simultaneous image buffers, open files and asset downloads.
	maxRestoreServices = 8
	restoreStatsFormat = "VMApple | restore transport: %d async requests, %d waits, %s, %d outstanding transfers"
)

type firmwareTransfer struct {
	name        string
	start, size uint32
}

type restoreMux struct {
	purple                       *purpleChannel
	bundle                       string // Nonempty only for a raw bootability reply.
	image                        *asrImage
	fetch                        *assetFetch
	local, replyPort             uint16
	tx, rx                       uint16
	sent, received, acknowledged uint32
	connected, closed            bool
	incoming, outgoing           []byte
	firmware                     []firmwareTransfer
	assetEnds                    []uint32
}

// All ports share USB transfer sequence numbers. Each connection owns
// its TCP sequence space, receive window, and framing.
type restoreLink struct {
	control  restoreMux
	nextPort uint16
	recent   [maxRestoreServices]closedPort
	nextSlot int
}

// Local ports are never reused. Keep only the endpoints and final sequence
// numbers needed to recognize a peer close crossing our own teardown.
type closedPort struct {
	local, remote  uint16
	sent, received uint32
}

var errRestoreRead = errors.New("reading restore transport")

func (session *restoreSession) servicePort(message dict, dataType string) (uint16, error) {
	port, valid := restoreDataPort(message)
	if !valid {
		return 0, errors.New("invalid restore data port")
	}

	if port == 0 {
		switch dataType {
		case "URLAsset":
			return 0, nil // Inline reply on the control connection.
		case "SystemImageData", "RecoveryOSASRImage":
			port = asrPort
		default:
			return 0, fmt.Errorf("%s requires a separate data port", dataType)
		}
	}

	if len(session.services) >= maxRestoreServices {
		return 0, errors.New("too many concurrent restore services")
	}

	service := session.listener(port)
	if service != nil {
		return 0, fmt.Errorf("guest port %d already in use for %s", port, service.serviceName())
	}

	return port, nil
}

func (session *restoreSession) listener(port uint16) *restoreMux {
	for _, service := range session.services {
		_, remote := service.ports()
		if remote == port {
			return service
		}
	}

	return nil
}

func (session *restoreSession) addService(service *restoreMux) {
	if session.services == nil {
		session.services = make([]*restoreMux, 0, maxRestoreServices)
	}

	session.services = append(session.services, service)
}

func (session *restoreSession) closeServices() {
	session.closeFile()

	// Cancel every pending download before waiting for any worker to exit.
	for _, service := range session.services {
		service.image.close()

		if service.fetch != nil {
			service.fetch.cancel()
		}
	}

	for _, service := range session.services {
		if service.fetch != nil {
			<-service.fetch.done
		}
	}

	session.services = nil
}

func (mux *restoreMux) controlChannel() bool {
	return mux.image == nil && mux.replyPort == 0
}

func (mux *restoreMux) serviceName() string {
	if mux.purple != nil {
		return "PurpleReverseProxy"
	}

	if mux.image != nil {
		return "ASR"
	}

	if mux.bundle != "" {
		return mux.bundle
	}

	return "URLAsset"
}

func (mux *restoreMux) ports() (uint16, uint16) {
	if mux.image != nil {
		return mux.local, mux.image.remote
	}

	if mux.replyPort != 0 {
		return mux.local, mux.replyPort
	}

	return restoreLocal, restorePort
}

func (mux *restoreMux) packet(flags byte, data []byte) []byte {
	order := binary.BigEndian

	packet := make([]byte, muxHeader+len(data))
	order.PutUint32(packet, muxTCP)
	order.PutUint32(packet[4:], uint32(len(packet)))
	order.PutUint32(packet[8:], muxHost)
	order.PutUint16(packet[12:], mux.tx)
	order.PutUint16(packet[14:], mux.rx)

	mux.tx++

	local, remote := mux.ports()
	order.PutUint16(packet[16:], local)
	order.PutUint16(packet[18:], remote)
	order.PutUint32(packet[20:], mux.sent)
	order.PutUint32(packet[24:], mux.received)
	packet[28] = 0x50
	packet[29] = flags
	order.PutUint16(packet[30:], muxWindow>>8)
	copy(packet[muxHeader:], data)

	mux.sent += uint32(len(data))

	if flags&(muxSYN|muxFIN) != 0 {
		mux.sent++
	}

	return packet
}

func (mux *restoreMux) enqueue(message dict) error {
	return mux.enqueuePlist(message, plist.XMLFormat)
}

func (mux *restoreMux) enqueuePlist(message dict, format int) error {
	limit := plistLimit

	// The separate URLAsset port always uses binary plists.
	name, large := firmwareReply(message)
	if large {
		limit = 96 << 20
	}

	if large || mux.replyPort != 0 {
		format = plist.BinaryFormat
	}

	data, err := plist.Marshal(message, format)
	if err != nil {
		return err
	}

	if len(data)+len(mux.outgoing) > limit {
		return errors.New("oversized outgoing restore plist")
	}

	if name != "" {
		transfer := firmwareTransfer{
			name:  name,
			start: mux.sent + uint32(len(mux.outgoing)),
			size:  uint32(4 + len(data)),
		}

		mux.firmware = append(mux.firmware, transfer)

		ui.Debug("VMApple | queued %s (%d bytes)", name, transfer.size)
	}

	mux.outgoing = binary.BigEndian.AppendUint32(mux.outgoing, uint32(len(data)))
	mux.outgoing = append(mux.outgoing, data...)

	return nil
}

// A URLAsset can share the control stream with other plists. Track the
// end of its frame, including the length prefix, in USBMux sequence space.
func (mux *restoreMux) queueReply(reply dict, session *restoreSession) error {
	// Keep the control stream's small objects and FileDataDone in XML.
	// Binary volume frames avoid base64 expansion and guest XML parsing.
	format := plist.XMLFormat

	stream := session.fileData
	if stream != nil && stream.binary && reply["FileData"] != nil {
		format = plist.BinaryFormat
	}

	err := mux.enqueuePlist(reply, format)
	if err != nil {
		return err
	}

	if reply["ResponseBodyDone"] != true {
		return nil
	}

	end := mux.sent + uint32(len(mux.outgoing))

	if !mux.connected {
		end++ // Synchronous data ports queue their reply before SYN.
	}

	mux.assetEnds = append(mux.assetEnds, end)
	session.assetQueued++

	ui.Debug("VMApple | URLAsset queued on port %d (end=%d)", mux.replyPort, end)

	return nil
}

func (mux *restoreMux) recordSentAssets(before uint32, session *restoreSession) {
	for _, end := range mux.assetEnds {
		if int32(mux.sent-end) < 0 {
			break
		}

		if int32(before-end) < 0 {
			session.assetSent++

			ui.Debug("VMApple | URLAsset sent on port %d (end=%d)", mux.replyPort, end)
		}
	}
}

func (mux *restoreMux) acknowledge(ack uint32, session *restoreSession) {
	// Only new ACKs during a transfer count toward the install watchdog.
	replyOrFirmware := mux.replyPort != 0 || len(mux.firmware) != 0
	if mux.purple == nil && ack != mux.acknowledged && (replyOrFirmware || mux.controlChannel() && session.fileName != "") {
		session.monitor.advance()
	}

	mux.acknowledgeFirmware(ack)
	mux.acknowledged = ack

	for len(mux.assetEnds) != 0 && int32(ack-mux.assetEnds[0]) >= 0 {
		mux.assetEnds = mux.assetEnds[1:]
		session.assetAcked++

		ui.Debug("VMApple | URLAsset acknowledged on port %d (ack=%d)", mux.replyPort, ack)
	}

	if mux.image != nil {
		mux.image.acknowledge(uint64(len(mux.outgoing)) + uint64(mux.sent-ack))
	}
}

func (mux *restoreMux) acknowledgeFirmware(ack uint32) {
	// Cumulative ACKs can cover adjacent plists and wrap the sequence number.
	for len(mux.firmware) != 0 {
		transfer := mux.firmware[0]

		after := int32(ack - transfer.start)
		if after >= int32(transfer.size) {
			ui.Debug("VMApple | USBMux acknowledged %s (%d bytes)", transfer.name, transfer.size)

			mux.firmware = mux.firmware[1:]

			continue
		}

		before := max(0, int32(mux.acknowledged-transfer.start))
		interval := max(firmwareLogInterval, int32(transfer.size)/16)

		if after > before && (before == 0 || after/interval != before/interval) {
			ui.Debug("VMApple | %s acknowledged %d of %d bytes", transfer.name, after, transfer.size)
		}

		break
	}
}

// An IN transfer can contain a partial length, part of a plist, or
// multiple plists. Only advance the protocol on complete messages.
func (mux *restoreMux) consume(data []byte, session *restoreSession) error {
	if mux.purple != nil {
		return mux.purpleInput(data)
	}

	if mux.image != nil {
		return mux.consumeASR(data)
	}

	if mux.replyPort != 0 {
		return fmt.Errorf("unexpected payload on %s reply port", mux.serviceName())
	}

	mux.incoming = append(mux.incoming, data...)

	for len(mux.incoming) >= 4 {
		size := int(binary.BigEndian.Uint32(mux.incoming))
		if size == 0 || size > plistLimit {
			return fmt.Errorf("invalid restore plist length %d", size)
		}

		if len(mux.incoming) < 4+size {
			break
		}

		var message dict

		format, err := plist.Unmarshal(mux.incoming[4:4+size], &message)
		if err != nil || message == nil || (format != plist.BinaryFormat && format != plist.XMLFormat) {
			return errors.New("invalid restored response")
		}

		mux.incoming = mux.incoming[4+size:]

		reply, err := session.handle(message)
		if err != nil {
			return err
		}

		if reply != nil {
			err = mux.queueReply(reply, session)
			if err != nil {
				return session.requestError(message, err)
			}
		}
	}

	if len(mux.incoming) == 0 {
		mux.incoming = nil
	}

	return nil
}

func (mux *restoreMux) validAck(ack uint32) bool {
	// Both ASR and the control stream can wrap their sequence numbers.
	return int32(ack-mux.acknowledged) >= 0 && int32(mux.sent-ack) >= 0
}

// Do not confirm disk writes while a split plist is still arriving, even
// if the guest acknowledged every byte of the final response.
func (mux *restoreMux) finalAcknowledged(session *restoreSession) bool {
	restoreFinished := session.finished && session.fileData == nil && len(session.services) == 0

	return mux.controlChannel() && restoreFinished && mux.streamDrained()
}

func (mux *restoreMux) streamDrained() bool {
	return mux.connected && len(mux.incoming) == 0 && len(mux.outgoing) == 0 && mux.sent == mux.acknowledged
}

func (mux *restoreMux) drained() bool {
	if mux.purple != nil || !mux.streamDrained() {
		return false
	}

	if mux.image != nil {
		return mux.image.stream != nil && mux.image.acked == mux.image.size
	}

	return mux.replyPort != 0 && mux.fetch == nil && mux.sent > 1 && len(mux.assetEnds) == 0
}

// USBMux uses RST for orderly disconnects as well as errors. A bare RST
// can carry the final cumulative acknowledgement and an optional reason.
func (mux *restoreMux) reset(flags byte, seq, ack uint32, data []byte, session *restoreSession) error {
	previous := mux.acknowledged
	validFlags := flags == muxRST || flags == muxRST|muxACK

	valid := mux.connected && validFlags && seq == mux.received && mux.validAck(ack)
	bareReset := len(data) == 0

	if valid && (!mux.controlChannel() || session.finished && bareReset) {
		mux.acknowledge(ack, session)
	}

	// A refused connection or flow-control failure is never an orderly close.
	reason := resetReason(data)
	failed := reason == "connection refused" || reason == "overflow" || reason == "amnesia"
	orderly := valid && !failed && (mux.drained() || bareReset && mux.finalAcknowledged(session))

	if !orderly || ui.Verbose {
		local, remote := mux.ports()
		inFlight := mux.sent - mux.acknowledged
		detail := fmt.Sprintf(resetDetailFormat, remote, local, flags, seq, mux.received, ack, previous, mux.sent, len(mux.outgoing), inFlight, reason, len(data))

		if !orderly {
			return fmt.Errorf("guest reset USBMux %s", detail)
		}

		ui.Debug("VMApple | USBMux peer closed %s on %s", mux.serviceName(), detail)
	}

	mux.closed = true

	return nil
}

func (mux *restoreMux) accept(frame []byte, session *restoreSession) ([][]byte, error) {
	order := binary.BigEndian

	if len(frame) == 0 {
		return nil, nil
	}

	if len(frame) < 16 || order.Uint32(frame[4:]) != uint32(len(frame)) || order.Uint32(frame[8:]) != muxDevice {
		return nil, errors.New("invalid USBMux transfer")
	}

	mux.rx = order.Uint16(frame[12:])

	if order.Uint32(frame) == 1 {
		return nil, nil
	}

	local, remote := mux.ports()
	if order.Uint32(frame) != muxTCP || len(frame) < muxHeader || order.Uint16(frame[16:]) != remote || order.Uint16(frame[18:]) != local {
		return nil, errors.New("unexpected USBMux protocol or port")
	}

	seq := order.Uint32(frame[20:])
	ack := order.Uint32(frame[24:])

	start := 16 + int(frame[28]>>4)*4
	flags := frame[29]

	if start < muxHeader || start > len(frame) {
		return nil, errors.New("invalid USBMux header length")
	}

	data := frame[start:]

	if mux.purple != nil {
		mux.purple.window = int(order.Uint16(frame[30:])) << 8

		if flags&muxRST != 0 {
			mux.closed = true

			return nil, nil
		}
	}

	if flags&muxRST != 0 {
		return nil, mux.reset(flags, seq, ack, data, session)
	}

	var packets [][]byte

	if !mux.connected {
		if flags != muxSYN|muxACK || ack != 1 || len(data) != 0 {
			return nil, errors.New("expected USBMux SYN-ACK")
		}

		mux.connected = true
		mux.received = seq + 1
		mux.acknowledged = ack

		packets = append(packets, mux.packet(muxACK, nil))

		if mux.purple != nil {
			err := mux.purpleHello()
			if err != nil {
				return nil, err
			}
		}

		if mux.image != nil {
			return packets, nil
		}

		if mux.fetch != nil {
			err := mux.finishAsset(session)
			if err != nil {
				return nil, fmt.Errorf("async URLAsset on guest port %d: %w", remote, err)
			}
		}

		if mux.controlChannel() {
			err := mux.enqueue(dict{"Label": "mago", "Request": "QueryType"})
			if err != nil {
				return nil, err
			}
		}
	} else {
		if flags&^(muxPSH|muxFIN) != muxACK || !mux.validAck(ack) {
			return nil, errors.New("unexpected USBMux acknowledgement")
		}

		mux.acknowledge(ack, session)

		fileQueued := mux.controlChannel() && session.fileName != "" && session.fileData == nil
		if fileQueued && len(mux.outgoing) == 0 && ack == mux.sent {
			ui.Debug("VMApple | USBMux acknowledged %s through FileDataDone", session.fileName)

			session.fileName = ""
		}

		if len(data) != 0 {
			if seq != mux.received {
				return nil, errors.New("out-of-order USBMux payload")
			}

			mux.received += uint32(len(data))

			err := mux.consume(data, session)
			if err != nil {
				return nil, err
			}
		}
	}

	if flags&muxFIN != 0 {
		drained := mux.purple != nil || mux.drained() || mux.finalAcknowledged(session)

		if !drained || seq+uint32(len(data)) != mux.received {
			return nil, errors.New("premature restore disconnect")
		}

		mux.received++
		mux.closed = true

		return [][]byte{mux.packet(muxACK, nil)}, nil
	}

	// Do not wait for a TCP FIN exchange on a USBMux data port.
	if mux.drained() {
		mux.closed = true

		return [][]byte{mux.packet(muxRST, nil)}, nil
	}

	before := mux.sent
	segment := muxChunk

	streaming := mux.image != nil && mux.image.stream != nil
	if streaming {
		segment = muxASRChunk
	}

	// USBMux advertises its receive window in 256-byte units.
	window := int(order.Uint16(frame[30:])) << 8

	for len(packets) < muxBatchSize {
		room := min(segment, window-int(mux.sent-ack))
		if room <= 0 {
			break
		}

		// A checksum can leave a short tail at the start of a window.
		// Keep sending across ASR chunk boundaries without waiting for an ACK.
		if streaming && len(mux.outgoing) == 0 {
			var err error

			mux.outgoing, err = mux.image.next()
			if err != nil {
				return nil, err
			}
		}

		// The peer may wait for FileDataDone before sending another ACK.
		// Fill the segment across plist boundaries while the window is open.
		for mux.controlChannel() && session.fileData != nil && len(mux.outgoing) < room {
			chunk, err := session.nextFileData()
			if err != nil {
				return nil, err
			}

			err = mux.queueReply(chunk, session)
			if err != nil {
				return nil, err
			}

			if session.fileData == nil {
				ui.Debug("VMApple | queued %s FileDataDone", session.fileName)
			}
		}

		size := min(room, len(mux.outgoing))
		if size == 0 {
			break
		}

		packets = append(packets, mux.packet(muxACK, mux.outgoing[:size]))

		mux.outgoing = mux.outgoing[size:]
	}

	mux.recordSentAssets(before, session)

	if len(data) > 0 && len(packets) == 0 {
		packets = append(packets, mux.packet(muxACK, nil))
	}

	return packets, nil
}

func (link *restoreLink) open(mux *restoreMux, packets [][]byte, session *restoreSession) ([][]byte, error) {
	// Guest ephemeral ports can overlap our range. Preserve the requested
	// DataPort and skip all active and queued listeners on the host side.
	for {
		if len(packets) >= muxBatchSize || link.nextPort == 65535 {
			return nil, errors.New("no available USBMux transfer slot")
		}

		link.nextPort++
		if link.nextPort != restorePort && session.listener(link.nextPort) == nil {
			break
		}
	}

	mux.local = link.nextPort

	_, remote := mux.ports()
	ui.Debug("VMApple | opening %s on guest port %d (local %d)", mux.serviceName(), remote, mux.local)

	mux.tx = link.control.tx
	mux.rx = link.control.rx
	packets = append(packets, mux.packet(muxSYN, nil))

	link.control.tx = mux.tx

	return packets, nil
}

// A final ACK and the peer's RST can already be in consecutive USB
// transfers when we send our RST. Match only a recently retired endpoint.
func (link *restoreLink) lateClose(frame []byte) bool {
	order := binary.BigEndian
	local := order.Uint16(frame[18:])

	if local == 0 || order.Uint32(frame[4:]) != uint32(len(frame)) || order.Uint32(frame[8:]) != muxDevice || frame[28]>>4 != 5 {
		return false
	}

	remote := order.Uint16(frame[16:])

	for _, port := range link.recent {
		if port.local != local || port.remote != remote {
			continue
		}

		seq := order.Uint32(frame[20:])
		ack := order.Uint32(frame[24:])

		switch frame[29] {
		case muxRST, muxRST | muxACK:
			if ui.Verbose {
				reason := resetReason(frame[muxHeader:])
				ui.Debug("VMApple | late USBMux reset on port %d (local %d, seq=%d ack=%d reason=%q)", remote, local, seq, ack, reason)
			}

			return true
		case muxACK, muxACK | muxFIN:
			return len(frame) == muxHeader && seq == port.received && ack == port.sent
		}
	}

	return false
}

func (link *restoreLink) receive(frame []byte, session *restoreSession) ([][]byte, error) {
	order := binary.BigEndian
	mux := &link.control
	index := -1

	if len(frame) >= muxHeader && order.Uint32(frame) == muxTCP && order.Uint16(frame[18:]) != restoreLocal {
		local := order.Uint16(frame[18:])

		channel := session.purple.lookup(local)
		if channel != nil {
			channel.tx = link.control.tx
			channel.rx = link.control.rx

			packets, err := channel.accept(frame, session)
			if err != nil {
				session.purple.protocolErrors++
				ui.Debug("VMApple | PurpleReverseProxy channel closed local=%d phase=%d error=%v", local, channel.purple.phase, err)

				channel.closed = true
				packets = [][]byte{channel.packet(muxRST, nil)}
			}

			link.control.tx = channel.tx
			link.control.rx = channel.rx

			return packets, nil
		}

		for position, service := range session.services {
			if local != 0 && service.local == local {
				index = position
				mux = service

				break
			}
		}

		if index == -1 {
			if link.lateClose(frame) {
				link.control.rx = order.Uint16(frame[12:])

				return nil, nil
			}

			return nil, fmt.Errorf("unexpected USBMux connection on port %d", local)
		}

		mux.tx = link.control.tx
		mux.rx = link.control.rx
	}

	packets, err := mux.accept(frame, session)
	if err != nil {
		return nil, session.transferError(err)
	}

	link.control.tx = mux.tx
	link.control.rx = mux.rx

	if index >= 0 && mux.closed {
		local, remote := mux.ports()

		link.recent[link.nextSlot] = closedPort{local: local, remote: remote, sent: mux.sent, received: mux.received}
		link.nextSlot = (link.nextSlot + 1) % len(link.recent)

		mux.image.close()

		session.services = slices.Delete(session.services, index, index+1)

		ui.Debug("VMApple | USBMux acknowledged %s on guest port %d (%d outstanding transfers)", mux.serviceName(), remote, len(session.services))
	}

	// Several requests can share one control frame. Defer excess SYNs
	// to the next exchange when a response already fills the USB batch.
	for _, service := range session.services {
		if len(packets) == muxBatchSize {
			break
		}

		if service.local != 0 {
			continue
		}

		packets, err = link.open(service, packets, session)
		if err != nil {
			return nil, session.transferError(err)
		}
	}

	return packets, nil
}

func serveRestore(reader io.Reader, writer io.Writer, session *restoreSession) error {
	// Sequence zero was consumed by USBMux v2 setup in the child.
	link := restoreLink{control: restoreMux{tx: 1, rx: 0xffff}, nextPort: restoreLocal}
	control := &link.control

	defer func() {
		if session.started {
			ui.Debug(restoreStatsFormat, session.asyncRequests, session.asyncWaits, session.assetStats(), len(session.services))
		}

		if session.purple != nil {
			session.purple.close()
		}

		session.closeServices()
	}()

	frame := make([]byte, muxLimit)
	batch := make([]byte, 1, 1+muxBatchSize*(4+muxHeader+muxASRChunk))

	for first := true; ; first = false {
		_, err := io.ReadFull(reader, frame[:4])
		if err != nil {
			return fmt.Errorf("%w: %w", errRestoreRead, err)
		}

		size := binary.BigEndian.Uint32(frame[:4])
		if size > muxLimit || (first && size != 0) {
			return errors.New("invalid restore transport length")
		}

		_, err = io.ReadFull(reader, frame[:size])
		if err != nil {
			return fmt.Errorf("%w: %w", errRestoreRead, err)
		}

		var packets [][]byte

		if first {
			packets = [][]byte{control.packet(muxSYN, nil)}
		} else {
			packets, err = link.exchange(frame[:size], session)
			if err != nil {
				return err
			}

			// Do not release the engine until the guest has acknowledged
			// the final response (including ReceivedFinalStatusMsg).
			if control.finalAcknowledged(session) {
				end := byte(endSession)

				if session.started {
					ui.Debug("VMApple | final restore response acknowledged, %d trailing messages", session.trailingMessages)
					end = confirmWrites
				}

				_, err = writer.Write([]byte{end})
				return err
			}
		}

		batch = batch[:1]
		batch[0] = byte(len(packets))

		if session.purple.polling() {
			batch[0] |= purplePoll
		}

		for _, packet := range packets {
			batch = binary.BigEndian.AppendUint32(batch, uint32(len(packet)))
			batch = append(batch, packet...)
		}

		_, err = writer.Write(batch)
		if err != nil {
			return err
		}
	}
}

// Canonical volume metadata can arrive alone or in a firmware group.
func firmwareReply(message dict) (string, bool) {
	if response, ok := message["FirmwareResponseData"].(dict); ok {
		return "FirmwareResponseData", largeFirmware(response)
	}

	large := message["KernelCacheFile"] != nil || message["SystemImageCanonicalMetadataFile"] != nil

	if message["NorImageData"] != nil {
		return "NORData", large
	}

	for kind, group := range firmwareGroups {
		if message[group.list] != nil || message[group.data] != nil {
			return kind, largeFirmware(message[group.data])
		}
	}

	return "", large
}

// Reserve room for base64 expansion, plist tags and framing.
func largeFirmware(value any) bool {
	var size int

	switch data := value.(type) {
	case []byte:
		size = len(data)
	case dict:
		for _, raw := range data {
			image, _ := raw.([]byte)
			size += len(image)
		}
	}

	return size > plistLimit/2
}
