package arm64

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"howett.net/plist"

	"github.com/coalaura/mago/internal/host"
)

type testManifest struct {
	Magic   string `asn1:"ia5"`
	Version int
}

type finalStatusCase struct {
	fields  dict
	success bool
}

func TestInstallNeverReusesDisks(t *testing.T) {
	t.Chdir(t.TempDir())

	attempts := [...]bool{false, true, true}
	seen := make(map[string]bool, len(attempts))

	for _, install := range attempts {
		machine, err := openARMDisks(install)
		if err != nil {
			t.Fatal(err)
		}

		machine.Close()

		if seen[machine.dir] {
			t.Fatal("install attempted to reuse", machine.dir)
		}

		seen[machine.dir] = true

		_, err = os.Stat(filepath.Join(machine.dir, "root.img"))
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestRestoreProtocol(t *testing.T) {
	fields := [...]string{"SerialNumber", "HardwareModel", "Type", "Result", "RestoreProtocolVersion"}

	for _, key := range fields {
		response := queryResponse()
		delete(response, key)

		session := restoreSession{serial: "VM0123456789", media: testRestoreMedia(t)}

		_, err := session.handle(response)
		if err == nil || session.started {
			t.Fatalf("started without %s", key)
		}
	}

	session := restoreSession{serial: "VM0123456789", media: testRestoreMedia(t)}
	reply, err := session.handle(queryResponse())

	if err != nil || reply["Request"] != "StartRestore" || session.finished {
		t.Fatalf("start: %v", err)
	}

	opts := reply["RestoreOptions"].(dict)
	dataTypes := opts["SupportedDataTypes"].(dict)

	if dataTypes["URLAsset"] != true || dataTypes["RecoveryOSASRImage"] != true || opts["SystemImageFormat"] != "AEAWrappedDiskImage" {
		t.Fatal("missing ASR capabilities")
	}

	_, hasRestorePolicy := dataTypes["RestoreLocalPolicy"]
	if hasRestorePolicy {
		t.Fatal("advertised unsupported RestoreLocalPolicy")
	}

	if dataTypes["RecoveryOSLocalPolicy"] != false {
		t.Fatal("missing required RecoveryOSLocalPolicy capability")
	}

	_, err = session.handle(dict{"MsgType": "DataRequestMsg", "DataType": "RestoreLocalPolicy"})
	if err == nil || !strings.Contains(err.Error(), `unsupported restore request "RestoreLocalPolicy"`) || session.finished {
		t.Fatalf("unexpected RestoreLocalPolicy result: err=%v, finished=%t", err, session.finished)
	}

	types := opts["SupportedMessageTypes"].(dict)

	required := [...]string{"MsgType", "ProvisioningInfo", "ProvisioningAck", "BBUpdateStatusMsg", "ProvisioningStatusMsg", "ReceivedFinalStatusMsg"}

	for _, key := range required {
		if types[key] != false {
			t.Fatalf("missing required %s", key)
		}
	}

	response, err := session.handle(dict{"MsgType": "DataRequestMsg", "DataType": "BuildIdentityDict", "Arguments": dict{"IsRecoveryOS": true}})
	if err != nil || response["BuildIdentityDict"].(dict)["Info"].(dict)["Variant"] != "macOS Customer" {
		t.Fatalf("recovery identity: %v", err)
	}

	_, err = session.handle(dict{"MsgType": "DataRequestMsg", "DataType": "Unknown"})
	if err == nil || session.finished {
		t.Fatal("accepted unknown request")
	}

	checkpoint := dict{
		"MsgType":             "CheckpointMsg",
		"CHECKPOINT_RESULT":   uint64(10),
		"CHECKPOINT_COMPLETE": true,
		"CHECKPOINT_NAME":     "is_host_compatible",
	}

	_, err = session.handle(checkpoint)
	if err != nil {
		t.Fatal(err)
	}

	_, err = session.handle(dict{"MsgType": "StatusMsg", "Status": uint64(10)})
	if err == nil || session.finished || !strings.Contains(err.Error(), "is_host_compatible") {
		t.Fatal("lost failing checkpoint")
	}
}

func TestSignedRestoreFailure(t *testing.T) {
	session := restoreSession{started: true}

	checkpoint := dict{
		"MsgType":             "CheckpointMsg",
		"CHECKPOINT_NAME":     "update_ticket",
		"CHECKPOINT_RESULT":   int64(-1),
		"CHECKPOINT_COMPLETE": true,
		"CHECKPOINT_ERROR":    "failed to request root ticket",
	}

	encoded, err := plist.Marshal(checkpoint, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}

	var message dict

	_, err = plist.Unmarshal(encoded, &message)
	if err != nil {
		t.Fatal(err)
	}

	_, err = session.handle(message)
	if err != nil {
		t.Fatal(err)
	}

	_, err = session.handle(dict{"MsgType": "StatusMsg", "Status": int64(-1)})
	if err == nil || session.finished {
		t.Fatal("accepted failed restore")
	}

	failure := err.Error()
	if !strings.Contains(failure, `"update_ticket" (-1)`) || !strings.Contains(failure, "status -1") {
		t.Fatal("lost signed checkpoint or status", err)
	}
}

func TestRestoreTransport(t *testing.T) {
	session := restoreSession{serial: "VM0123456789"}

	mux := restoreMux{tx: 1, rx: 0xffff}
	mux.packet(muxSYN, nil)

	batch, err := mux.accept(deviceTCP(muxSYN|muxACK, 0, 1, nil), &session)
	if err != nil || len(batch) != 2 || !bytes.Contains(batch[1], []byte("QueryType")) {
		t.Fatalf("handshake: %v", err)
	}

	raw, err := plist.Marshal(queryResponse(), plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}

	msg := binary.BigEndian.AppendUint32(nil, uint32(len(raw)))
	msg = append(msg, raw...)

	for _, value := range msg {
		if session.finished {
			t.Fatal("accepted incomplete response")
		}

		_, err = mux.accept(deviceTCP(muxACK, mux.received, mux.sent, []byte{value}), &session)
		if err != nil {
			t.Fatal(err)
		}
	}

	if !session.finished || session.started || len(mux.outgoing) != 0 {
		t.Fatal("probe sent StartRestore")
	}
}

func TestRestoreFlowControl(t *testing.T) {
	var session restoreSession

	mux := restoreMux{connected: true, sent: 1, outgoing: make([]byte, 2*muxWindow)}

	packet := deviceTCP(muxACK, 0, 1, nil)
	binary.BigEndian.PutUint16(packet[30:], 1)

	batch, err := mux.accept(packet, &session)
	if err != nil || len(batch) != 1 || len(batch[0]) != muxHeader+256 {
		t.Fatal("ignored advertised window")
	}

	batch, err = mux.accept(deviceTCP(muxACK, 0, mux.sent, nil), &session)
	if err != nil || len(batch) > muxBatchSize || mux.sent-mux.acknowledged != muxWindow {
		t.Fatal("did not fill the advertised window", err)
	}

	batch, err = mux.accept(deviceTCP(muxACK, 0, mux.acknowledged, nil), &session)
	if err != nil || len(batch) != 0 {
		t.Fatal("duplicate ACK opened a full window", err)
	}

	_, err = mux.accept(deviceTCP(muxACK, 0, mux.sent+1, nil), &session)
	if err == nil {
		t.Fatal("accepted impossible ack")
	}

	_, err = mux.accept(deviceTCP(muxACK, 99, mux.sent, []byte{1}), &session)
	if err == nil {
		t.Fatal("accepted gap")
	}

	err = mux.consume([]byte{255, 255, 255, 255}, &session)
	if err == nil {
		t.Fatal("oversized plist")
	}

	err = serveRestore(bytes.NewReader([]byte{0, 0, 0, 0}), new(bytes.Buffer), &session)
	if err == nil {
		t.Fatal("disconnect reported success")
	}
}

func TestRestoreEngineExit(t *testing.T) {
	session := restoreSession{started: true}

	_, err := session.handle(dict{"MsgType": "CheckpointMsg", "CHECKPOINT_NAME": "wait_for_storage"})
	if err != nil {
		t.Fatal(err)
	}

	disconnected := serveRestore(new(bytes.Buffer), io.Discard, &session)
	if !errors.Is(disconnected, io.EOF) {
		t.Fatalf("expected transport EOF: %v", disconnected)
	}

	err = session.restoreResult(disconnected, nil)
	if !errors.Is(err, io.EOF) {
		t.Fatalf("lost premature disconnect: %v", err)
	}

	exit := errors.New("exit status 1")

	err = session.restoreResult(disconnected, exit)
	if !errors.Is(err, exit) || !strings.Contains(err.Error(), "wait_for_storage") {
		t.Fatalf("lost engine exit or checkpoint: %v", err)
	}

	err = session.restoreResult(io.ErrUnexpectedEOF, exit)
	if !errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, exit) {
		t.Fatalf("masked a truncated restore asset: %v", err)
	}
}

func TestFinalStatusCodes(t *testing.T) {
	tests := []finalStatusCase{
		{dict{"Status": uint64(0)}, true},
		{dict{"Status": int64(0), "AMRError": uint64(0), "Error": int64(0)}, true},
		{dict{"AMRError": uint64(0)}, false},
		{dict{"Status": uint64(6), "AMRError": uint64(0)}, false},
		{dict{"Status": uint64(0), "AMRError": int64(-1)}, false},
		{dict{"Status": uint64(0), "AMRError": false}, false},
		{dict{"Status": "0"}, false},
		{dict{"Status": uint64(0), "Error": "disk error"}, false},
		{dict{"Status": uint64(0), "Error": dict{}}, false},
	}

	for _, test := range tests {
		session := restoreSession{started: true}
		test.fields["MsgType"] = "StatusMsg"

		reply, err := session.handle(test.fields)
		acknowledged := reply["MsgType"] == "ReceivedFinalStatusMsg"

		if (err == nil) != test.success || session.finished != test.success || acknowledged != test.success {
			t.Fatalf("status %v: reply %v, finished %v, err %v", test.fields, reply, session.finished, err)
		}
	}
}

func TestRestoreTransportCompletion(t *testing.T) {
	session := restoreSession{serial: "VM0123456789", media: testRestoreMedia(t)}

	mux := restoreMux{connected: true}

	frame := func(msg dict) []byte {
		encoded, err := plist.Marshal(msg, plist.BinaryFormat)
		if err != nil {
			t.Fatal(err)
		}

		return append(binary.BigEndian.AppendUint32(nil, uint32(len(encoded))), encoded...)
	}

	// Coalesced frames must not promote a progress update to completion.
	payload := append(frame(queryResponse()), frame(dict{"MsgType": "ProgressMsg", "Operation": uint64(13), "Progress": uint64(100)})...)

	batch, err := mux.accept(deviceTCP(muxACK, 0, 0, payload), &session)
	if err != nil || len(batch) != 1 || !bytes.Contains(batch[0], []byte("StartRestore")) || session.finished {
		t.Fatalf("start: %v", err)
	}

	status := dict{"MsgType": "StatusMsg", "Status": uint64(0), "AMRError": uint64(0)}

	batch, err = mux.accept(deviceTCP(muxACK, mux.received, mux.sent, frame(status)), &session)
	if err != nil || len(batch) != 1 || !bytes.Contains(batch[0], []byte("ReceivedFinalStatusMsg")) || !session.finished || mux.sent == mux.acknowledged {
		t.Fatal("missing final status handshake")
	}

	if mux.finalAcknowledged(&session) {
		t.Fatal("released disks before final ACK")
	}

	checkpoint := dict{"MsgType": "CheckpointMsg", "CHECKPOINT_NAME": "cleanup_send_final_status", "CHECKPOINT_COMPLETE": true, "CHECKPOINT_RESULT": uint64(0)}
	tail := frame(checkpoint)

	_, err = mux.accept(deviceTCP(muxACK, mux.received, mux.sent, tail[:3]), &session)
	if err != nil || mux.finalAcknowledged(&session) {
		t.Fatalf("split final checkpoint: %v", err)
	}

	_, err = mux.accept(deviceTCP(muxFIN|muxACK, mux.received, mux.sent, tail[3:]), &session)
	if err != nil || !mux.finalAcknowledged(&session) || session.trailingMessages != 1 {
		t.Fatalf("final FIN: %v", err)
	}

	finalFlags := [...]byte{muxACK, muxRST, muxRST | muxACK}

	for _, flags := range finalFlags {
		session := restoreSession{started: true}
		control := restoreMux{connected: true}
		payload := append(frame(status), tail...)
		payload = append(payload, frame(dict{"MsgType": "ProgressMsg", "Progress": uint64(100)})...)
		payload = append(payload, frame(status)...)

		packets, err := control.accept(deviceTCP(muxACK, 0, 0, payload), &session)
		if err != nil || len(packets) != 1 || bytes.Count(packets[0], []byte("ReceivedFinalStatusMsg")) != 1 || control.finalAcknowledged(&session) {
			t.Fatalf("coalesced drain: %v", err)
		}

		_, err = control.accept(deviceTCP(flags, control.received, control.sent, nil), &session)
		if err != nil || !control.finalAcknowledged(&session) || session.trailingMessages != 3 {
			t.Fatalf("final ACK %#x: %v", flags, err)
		}
	}
}

func TestLateRestoreFailures(t *testing.T) {
	invalidMessages := []dict{
		{"MsgType": "CheckpointMsg", "CHECKPOINT_NAME": "cleanup_send_final_status", "CHECKPOINT_COMPLETE": true, "CHECKPOINT_RESULT": int64(-1)},
		{"MsgType": "CheckpointMsg", "CHECKPOINT_NAME": "cleanup", "CHECKPOINT_COMPLETE": true, "CHECKPOINT_RESULT": "0"},
		{"MsgType": "CheckpointMsg", "CHECKPOINT_NAME": "cleanup", "CHECKPOINT_COMPLETE": true, "CHECKPOINT_ERROR": "failed"},
		{"MsgType": "DataRequestMsg"},
		{"MsgType": "AsyncDataRequestMsg"},
		{"MsgType": "StatusMsg", "Status": uint64(9)},
		{"MsgType": "StatusMsg"},
		{"MsgType": "ProgressMsg", "Progress": uint64(101)},
		{"MsgType": "AsyncWait", "AMRError": uint64(5)},
		{"MsgType": "Other"},
	}

	for _, message := range invalidMessages {
		session := restoreSession{started: true, finished: true}

		_, err := session.handle(message)
		if err == nil {
			t.Fatalf("accepted late message %v", message)
		}
	}

	closeFlags := [...]byte{muxACK | muxFIN, muxRST}

	for _, flags := range closeFlags {
		session := restoreSession{started: true, finished: true}
		mux := restoreMux{connected: true, sent: 12}

		_, err := mux.accept(deviceTCP(flags, 0, 11, nil), &session)
		if err == nil {
			t.Fatalf("premature close %#x", flags)
		}
	}
}

func TestFinalRestorePipe(t *testing.T) {
	// Start at the end of an install. Split the cleanup plist across the
	// packet acknowledging ReceivedFinalStatusMsg and the following packet.
	var (
		request  bytes.Buffer
		response bytes.Buffer
	)

	write := func(frame []byte) {
		request.Write(binary.BigEndian.AppendUint32(nil, uint32(len(frame))))
		request.Write(frame)
	}

	write(nil)
	write(deviceTCP(muxACK|muxSYN, 0, 1, nil))

	var replies restoreMux

	err := replies.enqueue(dict{"Request": "QueryType", "Label": "mago"})
	if err != nil {
		t.Fatal(err)
	}

	status := restoreFrame(t, dict{"MsgType": "StatusMsg", "Status": uint64(0)})
	write(deviceTCP(muxACK, 1, 1+uint32(len(replies.outgoing)), status))

	err = replies.enqueue(dict{"MsgType": "ReceivedFinalStatusMsg"})
	if err != nil {
		t.Fatal(err)
	}

	seq := 1 + uint32(len(status))
	ack := 1 + uint32(len(replies.outgoing))
	tail := restoreFrame(t, dict{"MsgType": "CheckpointMsg", "CHECKPOINT_NAME": "cleanup_send_final_status"})
	write(deviceTCP(muxACK, seq, ack, tail[:3]))
	write(deviceTCP(muxACK, seq+3, ack, tail[3:]))

	session := restoreSession{started: true}

	err = serveRestore(&request, &response, &session)
	if err != nil {
		t.Fatal(err)
	}

	out := response.Bytes()
	confirmed := len(out) != 0 && out[len(out)-1] == confirmWrites

	if request.Len() != 0 || session.trailingMessages != 1 || !confirmed || bytes.Count(out, []byte("ReceivedFinalStatusMsg")) != 1 {
		t.Fatal("expected a single acknowledged final response followed by disk confirmation")
	}
}

func TestRestoreProbePipe(t *testing.T) {
	var (
		request  bytes.Buffer
		response bytes.Buffer
	)

	write := func(encoded []byte) {
		request.Write(binary.BigEndian.AppendUint32(nil, uint32(len(encoded))))
		request.Write(encoded)
	}

	write(nil)
	write(deviceTCP(muxACK|muxSYN, 0, 1, nil))

	query, err := plist.Marshal(dict{"Request": "QueryType", "Label": "mago"}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}

	encoded, err := plist.Marshal(queryResponse(), plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}

	write(deviceTCP(muxACK, 1, uint32(5+len(query)), append(binary.BigEndian.AppendUint32(nil, uint32(len(encoded))), encoded...)))

	session := restoreSession{serial: "VM0123456789"}

	err = serveRestore(&request, &response, &session)
	if err != nil {
		t.Fatal(err)
	}

	if response.Bytes()[response.Len()-1] != endSession || !session.finished || bytes.Contains(response.Bytes(), []byte("StartRestore")) {
		t.Fatal("expected query-only close")
	}
}

func TestDFUTicket(t *testing.T) {
	nonceFields := " NONC:" + strings.Repeat("AB", 32) + " SNON:" + strings.Repeat("cd", 20) + " DCC:0:0:0"
	descriptor := "SCEP:0A CPFM:03" + nonceFields

	nonces, err := parseFirmwareNonces(descriptor)
	if err != nil {
		t.Fatal(err)
	}

	if nonces.epoch != 10 {
		t.Fatalf("got DFU chip epoch %d, want 10", nonces.epoch)
	}

	if nonces.cpfm != productionCPFM {
		t.Fatalf("got DFU chip fusing mode %02X, want %02X", nonces.cpfm, productionCPFM)
	}

	invalid := []string{
		"",
		"CPFM:03" + nonceFields,
		"SCEP:0A" + nonceFields,
		descriptor + " SCEP:01",
		descriptor + " CPFM:03",
		"SCEP:0A CPFM:01" + nonceFields,
		"SCEP:0A CPFM:3" + nonceFields,
		"SCEP:00 CPFM:03" + nonceFields,
		"SCEP:A CPFM:03" + nonceFields,
		"SCEP:100 CPFM:03" + nonceFields,
		"SCEP:xy CPFM:03" + nonceFields,
		descriptor + descriptor,
		descriptor + nonceFields,
		strings.Replace(descriptor, "AB", "pq", 1),
		strings.Replace(descriptor, "cd", "", 1),
	}

	for _, bad := range invalid {
		_, err := parseFirmwareNonces(bad)
		if err == nil {
			t.Fatalf("accepted invalid DFU descriptor %q", bad)
		}
	}

	session, component := testSigningSession(t, nonces)

	variants := [...]bool{false, true}

	for _, recovery := range variants {
		req, err := session.ticketRequest(recovery)
		if err != nil {
			t.Fatal(err)
		}

		obj := req["OS"].(dict)
		if obj["ESEC"] != true || obj["EPRO"] != true || obj["Info"] != nil {
			t.Fatal("wrong production component")
		}

		if req["ApECID"] != session.ecid || req["BaseSystem"] != nil || (req["RestoreKernelCache"] == nil) != recovery {
			t.Fatal("wrong production request")
		}

		if _, ok := component["EPRO"]; ok {
			t.Fatal("mutated build identity")
		}
	}

	args := dict{"Ap,VolumeUUID": host.UUID(), "Ap,NextStageIM4MHash": make([]byte, 48), "Ap,RecoveryOSPolicyNonceHash": make([]byte, 32)}

	req, payload, err := session.policyRequest(args)
	if err != nil || len(payload) != 22 || req["Ap,LocalBoot"] != true || req["ApNonce"] != nil || len(req["Ap,VolumeUUID"].([]byte)) != 16 {
		t.Fatal("invalid recovery policy request", err)
	}

	delete(args, "Ap,VolumeUUID")

	_, _, err = session.policyRequest(args)
	if err == nil {
		t.Fatal("missing recovery UUID")
	}
}

func TestBootSecurityDomain(t *testing.T) {
	nonces := firmwareNonces{ap: make([]byte, 32), sep: make([]byte, 20), epoch: 2, cpfm: productionCPFM}
	session, _ := testSigningSession(t, nonces)
	session.systemTicket = []byte("cached IM4M")
	session.media.erase["ApSecurityDomain"] = "0x12345678"

	header, err := session.bootIdentity()
	if err != nil {
		t.Fatal(err)
	}

	hash := sha512.Sum384(session.systemTicket)
	expected := append(hash[:], 0x78, 0x56, 0x34, 0x12, 2, 0, 0, 0, 3, 0, 0, 0)

	if !bytes.Equal(header, expected) {
		t.Fatalf("wrong boot identity: %x", header)
	}

	invalid := [...]any{nil, 1, "", "0", "-1", "0x100000000"}

	for _, domain := range invalid {
		session.media.erase["ApSecurityDomain"] = domain

		_, err = session.bootIdentity()
		if err == nil {
			t.Fatalf("accepted invalid domain %#v", domain)
		}
	}
}

func TestRestoreBootManifest(t *testing.T) {
	probe := restoreSession{}

	header, err := probe.bootIdentity()
	if err != nil || header != nil {
		t.Fatal("probe requested personalization", err)
	}

	// Give the system and RecoveryOS distinct IM4Ms so a cache mix-up is observable.
	var tickets [2][]byte

	for index := range tickets {
		tickets[index], err = asn1.Marshal(testManifest{Magic: "IM4M", Version: index})
		if err != nil {
			t.Fatal(err)
		}
	}

	calls := 0

	transport := restoreTransport(func(req *http.Request) (*http.Response, error) {
		defer req.Body.Close()

		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatal(err)
		}

		var request dict

		_, err = plist.Unmarshal(body, &request)
		if err != nil {
			t.Fatal(err)
		}

		system := request["RestoreKernelCache"] != nil
		if calls >= len(tickets) || system != (calls == 0) {
			t.Fatal("wrong request order or duplicate signing")
		}

		reply := testTicketReply(t, tickets[calls])
		calls++

		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})

	nonces := firmwareNonces{ap: make([]byte, 32), sep: make([]byte, 20), epoch: 2, cpfm: productionCPFM}
	session, _ := testSigningSession(t, nonces)
	session.signing = &http.Client{Transport: transport}

	hash := sha512.Sum384(tickets[0])
	expected := append(hash[:], 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0)

	header, err = session.bootIdentity()
	if err != nil || calls != 1 || !bytes.Equal(header, expected) {
		t.Fatal("wrong system boot measurement", err)
	}

	requests := [...]string{"RecoveryOSRootTicketData", "RootTicket", "RootTicket"}

	for _, name := range requests {
		reply, err := session.dataRequest(dict{"DataType": name})
		if err != nil {
			t.Fatal(err)
		}

		want := tickets[0]

		if name == "RecoveryOSRootTicketData" {
			want = tickets[1]
		}

		if calls != 2 || !bytes.Equal(reply["RootTicketData"].([]byte), want) {
			t.Fatal("wrong ticket for", name)
		}
	}
}

func TestSigningClient(t *testing.T) {
	client, err := newSigningClient()
	if err != nil {
		t.Fatal(err)
	}

	roots, err := x509.SystemCertPool()
	if err != nil {
		t.Fatal(err)
	}

	if !roots.AppendCertsFromPEM(appleRootPEM) {
		t.Fatal("invalid Apple root")
	}

	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("unexpected signing transport %T", client.Transport)
	}

	if transport == http.DefaultTransport || transport == mediaClient().Transport {
		t.Fatal("signing trust shared with other downloads")
	}

	config := transport.TLSClientConfig
	if config == nil || config.InsecureSkipVerify || config.ServerName != "" || !roots.Equal(config.RootCAs) {
		t.Fatal("expected system and Apple roots with normal hostname verification")
	}

	client.Transport = restoreTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != signingURL {
			t.Fatal("followed signing redirect")
		}

		return &http.Response{
			StatusCode: http.StatusTemporaryRedirect,
			Header:     http.Header{"Location": {"https://example.org/"}},
			Body:       http.NoBody,
		}, nil
	})

	_, err = requestTicket(t.Context(), client, dict{})
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatal("unexpected signing redirect handling", err)
	}
}

func TestSigningTLS(t *testing.T) {
	var handshakeErr error

	transport := restoreTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodHead || req.URL.String() != signingURL || req.Body != nil {
			t.Fatal("unexpected signing preflight")
		}

		if handshakeErr != nil {
			return nil, handshakeErr
		}

		return &http.Response{StatusCode: http.StatusMethodNotAllowed, Body: http.NoBody}, nil
	})

	client := &http.Client{Transport: transport}

	err := checkSigningTLS(t.Context(), client)
	if err != nil {
		t.Fatal(err)
	}

	handshakeErr = x509.UnknownAuthorityError{}
	err = checkSigningTLS(t.Context(), client)

	_, ok := errors.AsType[x509.UnknownAuthorityError](err)
	if !ok {
		t.Fatal("lost TLS failure", err)
	}
}

func TestSigningTransport(t *testing.T) {
	// Exercise envelope encoding only. This test never submits a ticket to a guest.
	fixture, err := asn1.Marshal(testManifest{Magic: "IM4M", Version: 0})
	if err != nil {
		t.Fatal(err)
	}

	reply := testTicketReply(t, fixture)
	status := 200

	transport := restoreTransport(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != "https://gs.apple.com/TSS/controller?action=2" || req.Method != "POST" {
			t.Fatal("unexpected ticket destination")
		}

		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})

	client := &http.Client{Transport: transport}

	ticket, err := requestTicket(t.Context(), client, dict{"@ApImg4Ticket": true})
	if err != nil || !bytes.Equal(ticket, fixture) {
		t.Fatal("invalid ticket framing", err)
	}

	payload, err := asn1.Marshal(im4p{"IM4P", "test", "1", []byte{1, 2, 3}})
	if err != nil {
		t.Fatal(err)
	}

	wrapped, err := image4(payload, ticket)
	if err != nil || !bytes.Contains(wrapped, payload) || !bytes.Contains(wrapped, ticket) {
		t.Fatal("invalid image framing", err)
	}

	_, err = image4(payload, payload)
	if err == nil {
		t.Fatal("accepted a payload as a ticket")
	}

	status = 503

	_, err = requestTicket(t.Context(), client, dict{})
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatal("HTTP failure lost")
	}

	invalid := []string{
		reply[:30],
		"STATUS=94&MESSAGE=REJECTED",
		"STATUS=0&MESSAGE=SUCCESS&REQUEST_STRING=<plist><dict/></plist>",
		"",
		strings.Replace(reply, "STATUS=0", "STATUS=4", 1),
	}

	for _, bad := range invalid {
		_, err := parseTicket([]byte(bad), "ApImg4Ticket")
		if err == nil {
			t.Fatal("accepted invalid ticket response")
		}
	}
}

func TestNORData(t *testing.T) {
	// Synthetic IM4M and IM4P values exercise framing without a signing service or IPSW.
	ticket, err := asn1.Marshal(testManifest{Magic: "IM4M"})
	if err != nil {
		t.Fatal(err)
	}

	read := func(name string) ([]byte, error) {
		if _, ok := restoreObjects[name]; !ok {
			t.Fatal("unpinned NOR component", name)
		}

		return asn1.Marshal(im4p{"IM4P", "test", "1", []byte(name)})
	}

	keyed, err := norData(dict{"FlashVersion1": false}, ticket, read)
	if err != nil {
		t.Fatal(err)
	}

	legacy, err := norData(nil, ticket, read)
	if err != nil {
		t.Fatal(err)
	}

	names := [...]string{"iBoot", "Ap,rOSLogo1", "Ap,rOSLogo2", "AppleLogo", "DeviceTree", "RecoveryMode"}

	images, ok := keyed["NorImageData"].(dict)
	if !ok || len(images) != len(names) || images["LLB"] != nil {
		t.Fatal("incorrect NOR image dictionary with FlashVersion1=false")
	}

	ordered, ok := legacy["NorImageData"].([]any)
	if !ok || len(ordered) != len(names) {
		t.Fatal("incorrect legacy NOR image array")
	}

	check := func(name string, keyedImage, legacyImage any) {
		t.Helper()

		payload, err := read(name)
		if err != nil {
			t.Fatal(err)
		}

		want, err := image4(payload, ticket)
		if err != nil {
			t.Fatal(err)
		}

		keyedData, _ := keyedImage.([]byte)
		if !bytes.Equal(keyedData, want) {
			t.Fatalf("incorrect %s envelope in keyed NOR reply", name)
		}

		legacyData, _ := legacyImage.([]byte)
		if !bytes.Equal(legacyData, want) {
			t.Fatalf("incorrect %s envelope in legacy NOR reply", name)
		}
	}

	check("LLB", keyed["LlbImageData"], legacy["LlbImageData"])

	for index, name := range names {
		check(name, images[name], ordered[index])
	}

	fail := func(name string) ([]byte, error) {
		if name == "RecoveryMode" {
			return nil, io.ErrUnexpectedEOF
		}

		return read(name)
	}

	reply, err := norData(nil, ticket, fail)
	if reply != nil || !errors.Is(err, io.ErrUnexpectedEOF) || !strings.Contains(err.Error(), "RecoveryMode") {
		t.Fatal("expected component failure without a partial NOR reply", err)
	}
}

func TestRestoreNORRequest(t *testing.T) {
	media := testRestoreMedia(t)
	media.source = filepath.Join(t.TempDir(), "missing.ipsw")

	session := restoreSession{
		started:      true,
		media:        media,
		systemTicket: []byte("cached"),
		fileData:     bootBytes([]byte{1}),
	}

	request := dict{"MsgType": "DataRequestMsg", "DataType": "NORData"}

	reply, err := session.handle(request)
	if reply != nil || err == nil || errors.Is(err, os.ErrNotExist) {
		t.Fatal("started NOR transfer during a boot object transfer")
	}

	session.fileData = nil

	reply, err = session.handle(request)
	if reply != nil || !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "LLB") {
		t.Fatal("expected NOR request to report missing LLB source", err)
	}
}

func TestRestoreLargeReply(t *testing.T) {
	var session restoreSession

	// RestoreOS can wait for a full window before acknowledging. Make the
	// first window cross the TCP sequence number wrap.
	start := ^uint32(0) - 64000
	mux := restoreMux{connected: true, sent: start, acknowledged: start}
	image := bytes.Repeat([]byte{1, 2, 3}, 450000)

	err := mux.enqueue(dict{"NorImageData": []any{image}})
	if err != nil {
		t.Fatal(err)
	}

	expected := bytes.Clone(mux.outgoing)
	wire := make([]byte, 0, len(expected))

	for len(wire) < len(expected) {
		packets, err := mux.accept(deviceTCP(muxACK, 0, mux.sent, nil), &session)
		if err != nil || len(packets) > muxBatchSize {
			t.Fatal("invalid reply batch", err)
		}

		if len(mux.firmware) != 1 || mux.firmware[0].name != "NORData" {
			t.Fatal("expected one pending NOR transfer", mux.firmware)
		}

		before := len(wire)

		for _, frame := range packets {
			if len(frame) > 16<<10 || binary.BigEndian.Uint32(frame[20:]) != start+uint32(len(wire)) {
				t.Fatalf("invalid USB transfer at byte %d", len(wire))
			}

			wire = append(wire, frame[muxHeader:]...)
		}

		if len(wire)-before != min(muxWindow, len(expected)-before) {
			t.Fatalf("short or excessive batch at byte %d", before)
		}
	}

	packets, err := mux.accept(deviceTCP(muxACK, 0, mux.sent, nil), &session)
	if err != nil || len(packets) != 0 || mux.sent != mux.acknowledged || len(mux.firmware) != 0 {
		t.Fatal("invalid final acknowledgement", err)
	}

	if !bytes.Equal(wire, expected) {
		t.Fatal("corrupt NOR reply")
	}
}

func TestASR(t *testing.T) {
	source := bytes.Repeat([]byte{9, 7}, asrChunk+5)

	image := &asrImage{
		remote: asrPort,
		size:   uint64(len(source)),
		read: func(offset, size int64) io.Reader {
			return bytes.NewReader(source[offset : offset+size])
		},
	}

	mux := &restoreMux{image: image}
	session := &restoreSession{started: true, services: []*restoreMux{mux}}
	link := restoreLink{control: restoreMux{connected: true}, nextPort: restoreLocal}

	initial, err := link.receive(deviceTCP(muxACK, 0, 0, nil), session)
	if err != nil || len(initial) != 1 || initial[0][29] != muxSYN {
		t.Fatal("ASR open", err)
	}

	send := func(flags byte, payload []byte) []byte {
		t.Helper()

		packet := deviceTCP(flags, mux.received, mux.sent, payload)
		binary.BigEndian.PutUint16(packet[16:], asrPort)
		binary.BigEndian.PutUint16(packet[18:], mux.local)

		tx := link.control.tx

		packets, err := link.receive(packet, session)
		if err != nil {
			t.Fatal(err)
		}

		if image.stream != nil && image.offset == asrChunk && len(packets) != 9 {
			t.Fatalf("first ASR window used %d frames", len(packets))
		}

		var out []byte

		for _, pkt := range packets {
			if len(pkt) > 16<<10 {
				t.Fatal("oversized USB OUT transfer")
			}

			if binary.BigEndian.Uint16(pkt[12:]) != tx {
				t.Fatal("USB sequence gap")
			}

			tx++
			out = append(out, pkt[muxHeader:]...)
		}

		return out
	}

	command := func(msg dict) []byte {
		t.Helper()

		payload, err := plist.Marshal(msg, plist.XMLFormat)
		if err != nil {
			t.Fatal(err)
		}

		send(muxACK, payload[:3])

		return send(muxACK, payload[3:])
	}

	send(muxSYN|muxACK, nil)

	packet := command(dict{"Command": "Initiate", "Checksum Chunks": true})

	var info dict

	_, err = plist.Unmarshal(packet, &info)
	if err != nil || info["Payload"].(dict)["Size"] != uint64(len(source)) {
		t.Fatalf("invalid ASR info: %v", err)
	}

	validation := command(dict{"Command": "OOBData", "OOB Offset": uint64(1), "OOB Length": uint64(9)})
	if !bytes.Equal(validation, source[1:10]) {
		t.Fatal("validation bytes differ")
	}

	offsets := [...]uint64{uint64(len(source)), ^uint64(0)}

	for _, offset := range offsets {
		_, err := image.command(dict{"Command": "OOBData", "OOB Offset": offset, "OOB Length": uint64(1)})
		if err == nil {
			t.Fatal("unsafe validation range")
		}
	}

	data := command(dict{"Command": "Payload"})
	if len(data) != muxWindow {
		t.Fatal("short first payload window")
	}

	second := send(muxACK, nil)
	if len(second) != muxWindow {
		t.Fatal("stream stalled at a checksum boundary")
	}

	data = append(data, second...)

	for attempt := 0; attempt < 30 && !mux.closed; attempt++ {
		data = append(data, send(muxACK, nil)...)
	}

	chunks := (len(source) + asrChunk - 1) / asrChunk
	expected := make([]byte, 0, len(source)+chunks*sha1.Size)

	for len(source) > 0 {
		size := min(len(source), asrChunk)
		expected = append(expected, source[:size]...)
		sum := sha1.Sum(source[:size])
		expected = append(expected, sum[:]...)
		source = source[size:]
	}

	if !bytes.Equal(data, expected) || !mux.closed {
		t.Fatal("incorrect ASR stream or missing close")
	}

	if len(session.services) != 0 || session.finished {
		t.Fatal("ASR close completed the restore")
	}
}

func TestASRReset(t *testing.T) {
	image := &asrImage{remote: asrPort, size: osImageSize, offset: asrChunk * 2, acked: asrChunk}
	mux := &restoreMux{image: image, connected: true, local: restoreLocal + 1, sent: asrChunk}

	session := restoreSession{
		started:        true,
		lastCheckpoint: "restore_system_image",
		assetRequests:  1,
		assetQueued:    1,
		assetSent:      1,
		assetAcked:     1,
		services:       []*restoreMux{mux},
	}

	var link restoreLink

	frame := deviceTCP(muxRST, 0, 0, nil)
	binary.BigEndian.PutUint16(frame[16:], asrPort)
	binary.BigEndian.PutUint16(frame[18:], mux.local)

	_, err := link.receive(frame, &session)
	if err == nil || session.finished || len(session.services) == 0 {
		t.Fatal("ignored ASR reset")
	}

	expected := []string{
		"guest reset",
		"port=12345",
		"acknowledged=131072/11274289152",
		"URLAsset requests=1 queued=1 sent=1 acknowledged=1",
		"restore_system_image",
	}

	for _, text := range expected {
		if !strings.Contains(err.Error(), text) {
			t.Fatal("missing ASR context", err)
		}
	}
}

func TestRestoreFileTransfer(t *testing.T) {
	data := bytes.Repeat([]byte{1, 2, 3}, 8193)
	session := restoreSession{started: true, fileData: bootBytes(data)}

	out := make([]byte, 0, len(data))

	for session.fileData != nil {
		msg, err := session.nextFileData()
		if err != nil {
			t.Fatal(err)
		}

		if msg["FileDataDone"] == true {
			if !bytes.Equal(out, data) {
				t.Fatal("early end of file")
			}

			return
		}

		chunk := msg["FileData"].([]byte)
		if len(chunk) > 8192 {
			t.Fatal("oversized file chunk")
		}

		out = append(out, chunk...)
	}

	t.Fatal("missing terminal file message")
}

func TestRestoreFileDataWindow(t *testing.T) {
	sizes := []int{4301, 8192, 8*8192 + 1}
	window := 16 << 10

	for _, size := range sizes {
		data := bytes.Repeat([]byte{0xab}, size)
		session := restoreSession{started: true, fileName: "test", fileData: bootBytes(data)}
		mux := restoreMux{connected: true}

		// bootObject returns the first chunk in response to DataRequestMsg.
		msg, err := session.nextFileData()
		if err != nil {
			t.Fatal(err)
		}

		err = mux.enqueue(msg)
		if err != nil {
			t.Fatal(err)
		}

		expected := testFileStream(t, data)
		wire := make([]byte, 0, len(expected))

		for len(wire) < len(expected) {
			frame := deviceTCP(muxACK, 0, mux.sent, nil)
			binary.BigEndian.PutUint16(frame[30:], uint16(window>>8))

			packets, err := mux.accept(frame, &session)
			if err != nil || len(packets) == 0 || len(packets) > muxBatchSize {
				t.Fatal("invalid boot object batch", err)
			}

			before := len(wire)

			for _, packet := range packets {
				if len(packet) > muxHeader+muxChunk || binary.BigEndian.Uint32(packet[20:]) != uint32(len(wire)) {
					t.Fatal("invalid boot object segment")
				}

				wire = append(wire, packet[muxHeader:]...)
			}

			if len(wire)-before != min(window, len(expected)-before) {
				t.Fatalf("%d-byte object stalled or exceeded its window after %d bytes", size, len(wire))
			}
		}

		if !bytes.Equal(wire, expected) || session.fileData != nil || len(mux.outgoing) != 0 {
			t.Fatal("incomplete or corrupt boot object")
		}

		packets, err := mux.accept(deviceTCP(muxACK, 0, mux.sent, nil), &session)
		if err != nil || len(packets) != 0 || session.fileName != "" || session.finished {
			t.Fatal("unexpected response to file acknowledgement", err)
		}
	}
}

func testFileStream(t *testing.T, data []byte) []byte {
	t.Helper()

	var mux restoreMux

	for chunk := range slices.Chunk(data, 8192) {
		err := mux.enqueue(dict{"FileData": chunk})
		if err != nil {
			t.Fatal(err)
		}
	}

	err := mux.enqueue(dict{"FileDataDone": true})
	if err != nil {
		t.Fatal(err)
	}

	return mux.outgoing
}

func testSigningSession(t *testing.T, nonces firmwareNonces) (*restoreSession, dict) {
	t.Helper()

	session := &restoreSession{
		ctx:    t.Context(),
		nonces: nonces,
		ecid:   0xf0123456789abcde,
		media:  testRestoreMedia(t),
	}

	identity := session.media.erase
	identity["ApSecurityDomain"] = "0x1"
	identity["UniqueBuildID"] = []byte{1, 2}

	fields := [...]string{"Ap,OSLongVersion", "Ap,ProductMarketingVersion", "Ap,ProductType", "Ap,SDKPlatform", "Ap,Target", "Ap,TargetType"}

	for _, key := range fields {
		identity[key] = "fixture"
	}

	rules := []any{
		dict{"Conditions": dict{"ApRequiresImage4": true, "ApRawSecurityMode": true}, "Actions": dict{"ESEC": true}},
		dict{"Conditions": dict{"ApCurrentProductionMode": true}, "Actions": dict{"EPRO": true}},
		dict{"Conditions": dict{"ApRawProductionMode": false}, "Actions": dict{"EPRO": false}},
	}

	component := dict{
		"Digest":  make([]byte, sha512.Size384),
		"Trusted": true,
		"Info":    dict{"RestoreRequestRules": rules},
	}

	identity["Manifest"] = dict{"OS": component, "RestoreKernelCache": component, "BaseSystem": component}

	return session, component
}

func testTicketReply(t *testing.T, ticket []byte) string {
	t.Helper()

	encoded, err := plist.Marshal(dict{"ApImg4Ticket": ticket}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}

	return "STATUS=0&MESSAGE=SUCCESS&REQUEST_STRING=" + string(encoded)
}

func testRestoreMedia(t *testing.T) *restoreMedia {
	t.Helper()

	identity := func(variant string) dict {
		return dict{
			"ApChipID":  "0xFE00",
			"ApBoardID": "0x20",
			"Info": dict{
				"Variant":                variant,
				"DeviceClass":            "vma2macosap",
				"RestoreBehavior":        "Erase",
				"MinimumSystemPartition": uint64(13175),
				"BuildNumber":            IPSWBuild,
				"MacOSVariant":           "macOS Customer",
			},
		}
	}

	erase := identity("Customer Erase Install (IPSW)")
	recovery := identity("macOS Customer")

	wrong := identity("Customer Erase Install (IPSW)")
	wrong["ApBoardID"] = "0x21"

	_, err := selectIdentities([]dict{wrong, recovery})
	if err == nil {
		t.Fatal("accepted wrong model")
	}

	_, err = selectIdentities([]dict{erase, erase, recovery})
	if err == nil {
		t.Fatal("accepted duplicate identities")
	}

	media, err := selectIdentities([]dict{wrong, erase, recovery})
	if err != nil {
		t.Fatal(err)
	}

	return media
}

func queryResponse() dict {
	return dict{
		"SupportsBootedOSUSB":    true,
		"SerialNumber":           "VM0123456789",
		"Type":                   "com.apple.mobile.restored",
		"Result":                 "Success",
		"HardwareModel":          "VMA2MACOSAP",
		"RestoreProtocolVersion": uint64(15),
	}
}

func deviceTCP(flags byte, seq, ack uint32, data []byte) []byte {
	order := binary.BigEndian

	packet := new(restoreMux).packet(flags, data)
	order.PutUint32(packet[8:], muxDevice)
	order.PutUint16(packet[16:], restorePort)
	order.PutUint16(packet[18:], restoreLocal)
	order.PutUint32(packet[20:], seq)
	order.PutUint32(packet[24:], ack)

	return packet
}

func restoreFrame(t *testing.T, message dict) []byte {
	t.Helper()

	encoded, err := plist.Marshal(message, plist.BinaryFormat)
	if err != nil {
		t.Fatal(err)
	}

	frame := make([]byte, 4, 4+len(encoded))
	binary.BigEndian.PutUint32(frame, uint32(len(encoded)))

	return append(frame, encoded...)
}

func exchangeRestore(t *testing.T, link *restoreLink, session *restoreSession, mux *restoreMux, flags byte, payload []byte) [][]byte {
	t.Helper()

	local, remote := mux.ports()

	frame := deviceTCP(flags, mux.received, mux.sent, payload)
	binary.BigEndian.PutUint16(frame[16:], remote)
	binary.BigEndian.PutUint16(frame[18:], local)

	sequence := link.control.tx

	packets, err := link.receive(frame, session)
	if err != nil || len(packets) > muxBatchSize {
		t.Fatal("USBMux", err)
	}

	for _, packet := range packets {
		if binary.BigEndian.Uint16(packet[12:]) != sequence {
			t.Fatal("USB sequence gap")
		}

		sequence++

		if packet[29] == muxSYN {
			continue
		}

		if binary.BigEndian.Uint16(packet[16:]) != local || binary.BigEndian.Uint16(packet[18:]) != remote {
			t.Fatal("mixed channels")
		}
	}

	if link.control.tx != sequence {
		t.Fatal("incorrect next USB sequence number")
	}

	return packets
}

func TestRepeatedDCRTDiagnostic(t *testing.T) {
	newSession := func(prior bool) *restoreSession {
		session := &restoreSession{started: true, trace: &provisioningTrace{warnings: io.Discard}}

		if prior {
			message := dict{
				"MsgType":             "CheckpointMsg",
				"CHECKPOINT_NAME":     "create_production_dcrt",
				"CHECKPOINT_COMPLETE": true,
				"CHECKPOINT_RESULT":   int64(0),
				"CHECKPOINT_ERROR":    dcrtDiagnostic,
			}

			_, err := session.handle(message)
			if err != nil {
				t.Fatal(err)
			}
		}

		reply, err := session.handle(dict{"MsgType": "StatusMsg", "Status": uint64(0)})
		if err != nil || reply["MsgType"] != "ReceivedFinalStatusMsg" {
			t.Fatal(reply, err)
		}

		return session
	}

	cleanup := func() dict {
		return dict{
			"MsgType":             "CheckpointMsg",
			"CHECKPOINT_NAME":     "cleanup_send_final_status",
			"CHECKPOINT_COMPLETE": true,
			"CHECKPOINT_RESULT":   uint64(0),
			"CHECKPOINT_ERROR":    dcrtDiagnostic,
		}
	}

	session := newSession(true)

	reply, err := session.handle(cleanup())
	if err != nil || reply != nil || !session.cleanupWarning {
		t.Fatal("expected one warning", reply, err)
	}

	_, err = session.handle(cleanup())
	if err == nil {
		t.Fatal("accepted repeated cleanup")
	}

	_, err = newSession(false).handle(cleanup())
	if err == nil {
		t.Fatal("accepted unknown diagnostic")
	}

	invalidFields := dict{
		"CHECKPOINT_NAME":     "other",
		"CHECKPOINT_COMPLETE": false,
		"CHECKPOINT_RESULT":   int64(-1),
		"AMRError":            uint64(1),
		"Error":               "failed",
		"Status":              uint64(4),
		"CHECKPOINT_ERROR":    dcrtDiagnostic + " extra",
	}

	for key, value := range invalidFields {
		message := cleanup()
		message[key] = value

		_, err = newSession(true).handle(message)
		if err == nil {
			t.Fatal("accepted", key, value)
		}
	}

	requiredFields := [...]string{"CHECKPOINT_COMPLETE", "CHECKPOINT_RESULT"}

	for _, key := range requiredFields {
		message := cleanup()
		delete(message, key)

		_, err = newSession(true).handle(message)
		if err == nil {
			t.Fatal("missing", key)
		}
	}
}

func TestProvisioningSerial(t *testing.T) {
	var warnings bytes.Buffer

	trace := &provisioningTrace{warnings: &warnings}
	lines := [...]string{
		"Retrieving production UCRT failed, but proceeding anyways\r\n",
		"Failed to issue DCRT: private Unsupported certificate type: 1.\r\n",
		"Retrieving production DCRT failed, but proceeding anyways\r\n",
		"Skipping local policy generation.\r\n",
	}

	for _, line := range lines {
		for index := range len(line) {
			trace.Write([]byte{line[index]})
		}
	}

	output := warnings.String()
	if !trace.continuedDCRT.Load() || strings.Contains(output, "private") || strings.Count(output, "WARNING") != 2 {
		t.Fatal(output)
	}

	session := restoreSession{started: true, trace: trace}

	messages := [...]dict{
		{"MsgType": "CheckpointMsg", "CHECKPOINT_NAME": "create_production_dcrt", "CHECKPOINT_COMPLETE": true, "CHECKPOINT_RESULT": int64(0)},
		{"MsgType": "StatusMsg", "Status": int64(0)},
		{"MsgType": "CheckpointMsg", "CHECKPOINT_NAME": "cleanup_send_final_status", "CHECKPOINT_COMPLETE": true, "CHECKPOINT_RESULT": int64(0), "CHECKPOINT_ERROR": dcrtDiagnostic},
	}

	for _, message := range messages {
		_, err := session.handle(message)
		if err != nil {
			t.Fatal(err)
		}
	}

	if !session.cleanupWarning {
		t.Fatal("missing cleanup warning")
	}
}

func TestNormalPolicyOptIn(t *testing.T) {
	probe := restoreSession{experimentalPolicy: true, serial: "VM0123456789", media: testRestoreMedia(t)}

	start, err := probe.handle(queryResponse())
	if err != nil || start["RestoreOptions"].(dict)["SupportedDataTypes"].(dict)["RestoreLocalPolicy"] != true {
		t.Fatal("missing policy capability", err)
	}

	session, _ := testSigningSession(t, firmwareNonces{ap: make([]byte, 32), sep: make([]byte, 20), epoch: 2, cpfm: productionCPFM})
	session.experimentalPolicy = true

	next := bytes.Repeat([]byte{1}, 48)
	nonce := bytes.Repeat([]byte{2}, 32)

	args := dict{"Ap,VolumeUUID": host.UUID(), "Ap,NextStageIM4MHash": next, "Ap,LocalPolicyNonceHash": nonce}
	msg := dict{"MsgType": "DataRequestMsg", "DataType": "RestoreLocalPolicy", "Arguments": args}

	badRequests := []dict{
		{},
		{"Ap,VolumeUUID": host.UUID(), "Ap,NextStageIM4MHash": next, "Ap,RecoveryOSPolicyNonceHash": nonce},
		{"Ap,VolumeUUID": host.UUID(), "Ap,NextStageIM4MHash": next, "Ap,LocalPolicyNonceHash": make([]byte, 32)},
		{"Ap,VolumeUUID": "00000000-0000-0000-0000-000000000000", "Ap,NextStageIM4MHash": next, "Ap,LocalPolicyNonceHash": nonce},
		{"Ap,VolumeUUID": host.UUID(), "Ap,NextStageIM4MHash": next, "Ap,LocalPolicyNonceHash": nonce, "extra": true},
	}

	for _, bad := range badRequests {
		msg["Arguments"] = bad

		_, err := session.dataRequest(msg)
		if err == nil {
			t.Fatal("signed invalid request")
		}
	}

	msg["Arguments"] = args
	msg["DataPort"] = uint64(4)

	_, err = session.dataRequest(msg)
	if err == nil {
		t.Fatal("accepted separate service")
	}

	delete(msg, "DataPort")

	id := session.ecid + 1

	session.signing = &http.Client{Transport: restoreTransport(func(req *http.Request) (*http.Response, error) {
		defer req.Body.Close()

		body, err := io.ReadAll(req.Body)
		if err != nil {
			t.Fatal(err)
		}

		var data dict

		_, err = plist.Unmarshal(body, &data)
		if err != nil {
			t.Fatal(err)
		}

		if data["Ap,RecoveryOSPolicyNonceHash"] != nil || data["ApNonce"] != nil || !bytes.Equal(data["Ap,LocalPolicyNonceHash"].([]byte), nonce) || !bytes.Equal(data["Ap,NextStageIM4MHash"].([]byte), next) || data["ApECID"] != session.ecid {
			t.Fatal("wrong policy binding")
		}

		reply := testTicketReply(t, testBoundManifest(t, id))
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(reply))}, nil
	})}

	_, err = session.dataRequest(msg)
	if err == nil || !strings.Contains(err.Error(), "ECID=mismatch") {
		t.Fatal("identity mismatch", err)
	}

	id = session.ecid

	reply, err := session.dataRequest(msg)
	if err != nil || len(reply["Ap,LocalPolicy"].([]byte)) == 0 || session.normalReplies != 1 {
		t.Fatal("normal policy reply", err)
	}
}

func TestBootProofBoundaries(t *testing.T) {
	var b bootEvidence

	candidates := []bootExtents{{"main", "Preboot", 0x1000, 0x2000}, {"recovery", "Recovery", 0x3000, 0x4000}}

	write := func(line string) {
		for _, v := range []byte("VMApple | " + line + "\r\n") {
			b.Write([]byte{v})
		}
	}

	write("boot payload partition=main offset=0x1000 bytes=262144")
	write("boot attempt=2")
	write("boot payload partition=main offset=0x2000 bytes=262144")
	write("boot process hint=launchd instructions=1")
	write("boot process hint=WindowServer instructions=2")

	if b.report(candidates, io.Discard) {
		t.Fatal("combined separate attempts")
	}

	write("boot payload partition=main offset=0x1000 bytes=262144")

	if b.report(candidates, io.Discard) {
		t.Fatal("WindowServer alone cannot prove login")
	}

	write("boot process hint=Setup Assistant instructions=3")

	if !b.report(candidates, io.Discard) {
		t.Fatal("missed main Preboot")
	}

	write("boot process hint=recoveryosd instructions=3")

	if b.report(candidates, io.Discard) {
		t.Fatal("accepted recovery")
	}
}

func TestUCRTClockScope(t *testing.T) {
	var (
		c ucrtClock
		w bytes.Buffer
	)

	lines := []string{
		"com.apple.xpc.launchd|2026-12-29 03:44:47.643575",
		"Date: Tue, 29 Dec 2026 03:59:08 GMT",
		"URL: https://tbsc.apple.com/ucrt/vend2",
		"---------RESPONSE START---------",
		"Date: Tue, 29 Dec 2026 03:59:08 GMT",
		"----------RESPONSE END----------",
		"Date: Tue, 29 Dec 2026 03:59:08 GMT",
	}

	for _, s := range lines {
		c.observe([]byte(s), &w)
	}

	if strings.Count(w.String(), "14m21s") != 1 {
		t.Fatal(w.String())
	}
}
