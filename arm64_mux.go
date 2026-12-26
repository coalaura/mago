package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"

	"howett.net/plist"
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

	firmwareLogInterval = 512 << 10

	// Reserve one extra transfer for a short ASR tail or an ACK.
	// Keep in sync with MAX_TRANSFERS in usb.rs.
	muxBatchSize = (muxWindow+muxChunk-1)/muxChunk + 1

	// Bound simultaneous image buffers, open files and asset downloads.
	maxRestoreServices = 8
	restoreStatsFormat = "VMApple | restore transport: %d async requests, %d waits, URLAsset replies=%d/%d, %d outstanding transfers"
)

type firmwareTransfer struct {
	name        string
	start, size uint32
}

type restoreMux struct {
	image                        *asrImage
	fetch                        *assetFetch
	local, assetPort             uint16
	closing, closed              bool
	tx, rx                       uint16
	sent, received, acknowledged uint32
	connected                    bool
	incoming, outgoing           []byte
	firmware                     []firmwareTransfer
}

// All ports share USB transfer sequence numbers. Each connection owns
// its TCP sequence space, receive window, and framing.
type restoreLink struct {
	control  restoreMux
	nextPort uint16
}

var errRestoreRead = errors.New("reading restore transport")

func (session *restoreSession) servicePort(message dict, dataType string) (uint16, error) {
	port, valid := restoreDataPort(message)
	if !valid {
		return 0, errors.New("invalid restore data port")
	}

	if port == 0 {
		if dataType == "URLAsset" {
			return 0, nil // Inline reply on the control connection.
		}

		port = asrPort
	}

	if len(session.services) >= maxRestoreServices {
		return 0, errors.New("too many concurrent restore services")
	}

	for _, service := range session.services {
		_, remote := service.ports()
		if remote == port && !service.closing {
			return 0, fmt.Errorf("guest port %d already in use for %s", port, service.serviceName())
		}
	}

	return port, nil
}

func (session *restoreSession) addService(service *restoreMux) {
	if session.services == nil {
		session.services = make([]*restoreMux, 0, maxRestoreServices)
	}

	session.services = append(session.services, service)
}

func (session *restoreSession) pendingServices() int {
	pending := 0

	for _, service := range session.services {
		if !service.closing {
			pending++
		}
	}

	return pending
}

func (session *restoreSession) closeServices() {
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
	return mux.image == nil && mux.assetPort == 0
}

func (mux *restoreMux) serviceName() string {
	if mux.image != nil {
		return "ASR"
	}

	return "URLAsset"
}

func (mux *restoreMux) ports() (uint16, uint16) {
	if mux.image != nil {
		return mux.local, mux.image.remote
	}

	if mux.assetPort != 0 {
		return mux.local, mux.assetPort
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
	format := plist.XMLFormat
	limit := plistLimit

	// The separate URLAsset port always uses binary plists.
	name, large := firmwareReply(message)
	if large {
		limit = 96 << 20
	}

	if large || mux.assetPort != 0 {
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

		debug("VMApple | queued %s (%d bytes)", name, transfer.size)
	}

	mux.outgoing = binary.BigEndian.AppendUint32(mux.outgoing, uint32(len(data)))
	mux.outgoing = append(mux.outgoing, data...)

	return nil
}

func (mux *restoreMux) acknowledgeFirmware(ack uint32) {
	// Cumulative ACKs can cover adjacent plists and wrap the sequence number.
	for len(mux.firmware) != 0 {
		transfer := mux.firmware[0]

		after := int32(ack - transfer.start)
		if after >= int32(transfer.size) {
			debug("VMApple | USBMux acknowledged %s (%d bytes)", transfer.name, transfer.size)

			mux.firmware = mux.firmware[1:]

			continue
		}

		before := max(0, int32(mux.acknowledged-transfer.start))
		interval := max(firmwareLogInterval, int32(transfer.size)/16)

		if after > before && (before == 0 || after/interval != before/interval) {
			debug("VMApple | %s acknowledged %d of %d bytes", transfer.name, after, transfer.size)
		}

		break
	}
}

// An IN transfer can contain a partial length, part of a plist, or
// multiple plists. Only advance the protocol on complete messages.
func (mux *restoreMux) consume(data []byte, session *restoreSession) error {
	if mux.image != nil {
		return mux.consumeASR(data)
	}

	if mux.assetPort != 0 {
		return errors.New("unexpected payload on URLAsset reply port")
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
			err = mux.enqueue(reply)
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

	if flags&muxRST != 0 {
		return nil, fmt.Errorf("guest reset USBMux port %d (local %d, %d bytes in flight)", remote, local, mux.sent-mux.acknowledged)
	}

	data := frame[start:]

	var packets [][]byte

	if !mux.connected {
		if flags != muxSYN|muxACK || ack != 1 || len(data) != 0 {
			return nil, errors.New("expected USBMux SYN-ACK")
		}

		mux.connected = true
		mux.received = seq + 1

		packets = append(packets, mux.packet(muxACK, nil))

		if mux.image != nil {
			mux.acknowledged = ack

			return packets, nil
		}

		if mux.fetch != nil {
			err := mux.finishAsset()
			if err != nil {
				return nil, fmt.Errorf("async URLAsset on guest port %d: %w", remote, err)
			}

			session.assetReplies++
		}

		if mux.controlChannel() {
			err := mux.enqueue(dict{"Label": "mago", "Request": "QueryType"})
			if err != nil {
				return nil, err
			}
		}
	} else {
		// Sequence numbers wrap during a full system image transfer.
		if flags&^(muxPSH|muxFIN) != muxACK || int32(ack-mux.acknowledged) < 0 || int32(mux.sent-ack) < 0 {
			return nil, errors.New("unexpected USBMux acknowledgement")
		}

		mux.acknowledgeFirmware(ack)

		fileQueued := mux.controlChannel() && session.fileName != "" && session.fileData == nil
		if fileQueued && len(mux.outgoing) == 0 && ack == mux.sent {
			debug("VMApple | USBMux acknowledged %s through FileDataDone", session.fileName)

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

	mux.acknowledged = ack

	if mux.image != nil && !mux.closing {
		mux.image.acknowledge(uint64(len(mux.outgoing)) + uint64(mux.sent-ack))
	}

	// Both data services must drain before closing, even if the guest sends FIN first.
	imageDone := mux.image != nil && mux.image.stream != nil && mux.image.acked == mux.image.size
	drained := len(mux.outgoing) == 0 && (mux.sent == ack || mux.closing)
	canClose := drained && (mux.assetPort != 0 || imageDone)

	if flags&muxFIN != 0 {
		if !canClose || seq+uint32(len(data)) != mux.received || mux.closed {
			return nil, errors.New("premature restore disconnect")
		}

		mux.received++
		mux.closed = true

		flags := byte(muxACK)

		if !mux.closing {
			flags |= muxFIN
			mux.closing = true
		}

		return [][]byte{mux.packet(flags, nil)}, nil
	}

	if canClose && !mux.closing {
		mux.closing = true

		return [][]byte{mux.packet(muxACK|muxFIN, nil)}, nil
	}

	streaming := mux.image != nil && !mux.closing && mux.image.stream != nil

	// USBMux advertises its receive window in 256-byte units.
	window := int(order.Uint16(frame[30:])) << 8

	for len(packets) < muxBatchSize {
		room := min(muxChunk, window-int(mux.sent-ack))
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
			err := mux.enqueue(session.nextFileData())
			if err != nil {
				return nil, err
			}

			if session.fileData == nil {
				debug("VMApple | queued %s FileDataDone", session.fileName)
			}
		}

		size := min(room, len(mux.outgoing))
		if size == 0 {
			break
		}

		packets = append(packets, mux.packet(muxACK, mux.outgoing[:size]))

		mux.outgoing = mux.outgoing[size:]
	}

	if len(data) > 0 && len(packets) == 0 {
		packets = append(packets, mux.packet(muxACK, nil))
	}

	return packets, nil
}

func (link *restoreLink) open(mux *restoreMux, packets [][]byte) ([][]byte, error) {
	if len(packets) >= muxBatchSize || link.nextPort == 65535 {
		return nil, errors.New("no available USBMux transfer slot")
	}

	link.nextPort++
	mux.local = link.nextPort
	mux.tx = link.control.tx
	mux.rx = link.control.rx
	packets = append(packets, mux.packet(muxSYN, nil))

	link.control.tx = mux.tx

	return packets, nil
}

func (link *restoreLink) receive(frame []byte, session *restoreSession) ([][]byte, error) {
	order := binary.BigEndian
	mux := &link.control
	index := -1

	if len(frame) >= muxHeader && order.Uint32(frame) == muxTCP && order.Uint16(frame[18:]) != restoreLocal {
		local := order.Uint16(frame[18:])

		for position, service := range session.services {
			if local != 0 && service.local == local {
				index = position
				mux = service

				break
			}
		}

		if index == -1 {
			return nil, fmt.Errorf("unexpected USBMux connection on port %d", local)
		}

		mux.tx = link.control.tx
		mux.rx = link.control.rx
	}

	wasClosing := mux.closing

	packets, err := mux.accept(frame, session)
	if err != nil {
		return nil, session.transferError(err)
	}

	link.control.tx = mux.tx
	link.control.rx = mux.rx

	// Data is complete when the last byte is acknowledged. Keep routing
	// the TCP connection until both FINs have also been acknowledged.
	if !wasClosing && mux.closing {
		_, port := mux.ports()
		debug("VMApple | USBMux acknowledged %s on guest port %d (%d outstanding transfers)", mux.serviceName(), port, session.pendingServices())
	}

	if index >= 0 && mux.closed && mux.sent == mux.acknowledged {
		mux.image.close()
		session.services = slices.Delete(session.services, index, index+1)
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

		packets, err = link.open(service, packets)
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
			debug(restoreStatsFormat, session.asyncRequests, session.asyncWaits, session.assetReplies, session.assetRequests, session.pendingServices())
		}

		session.closeServices()
	}()

	frame := make([]byte, muxLimit)
	batch := make([]byte, 1, 1+muxBatchSize*(4+muxHeader+muxChunk))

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
			packets, err = link.receive(frame[:size], session)
			if err != nil {
				return err
			}

			// Do not release the engine until the guest has acknowledged
			// the final response (including ReceivedFinalStatusMsg).
			if session.finished && session.fileData == nil && len(control.outgoing) == 0 && control.acknowledged == control.sent {
				end := byte(endSession)

				if session.started {
					end = confirmWrites
				}

				_, err = writer.Write([]byte{end})
				return err
			}
		}

		batch = batch[:1]
		batch[0] = byte(len(packets))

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
