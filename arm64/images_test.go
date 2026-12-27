package arm64

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"howett.net/plist"
)

type firmwareImageCase struct {
	kind       string
	args, want dict
	signed     []string
}

func TestFirmwareImages(t *testing.T) {
	media := testRestoreMedia(t)

	media.erase["Manifest"] = dict{
		"Z": dict{"Info": dict{"IsEarlyAccessFirmware": true, "IsFUDFirmware": true}},
		"A": dict{"Info": dict{"IsEarlyAccessFirmware": true}},
		"B": dict{"Info": dict{"IsFUDFirmware": true}},
		"C": dict{"Info": dict{"IsiBootEANFirmware": true, "IsEarlyAccessFirmware": false}},
		"D": dict{"Info": dict{"IsFUDFirmware": "true"}, "IsEarlyAccessFirmware": true},
	}

	media.recovery["Manifest"] = dict{"R": dict{"Info": dict{"IsFUDFirmware": true}}}

	calls := make([]string, 0, 2)

	sign := func(name string, recovery bool) ([]byte, error) {
		if recovery != (name == "R") {
			t.Fatal("wrong ticket for", name)
		}

		calls = append(calls, name)

		return []byte("signed " + name), nil
	}

	tests := []firmwareImageCase{
		{"EANData", dict{"EANImageList": true}, dict{"EANImageList": []string{"A", "Z"}}, nil},
		{"EANData", dict{"EANImageList": true, "ImageName": "B"}, dict{"EANImageList": []string{"A", "Z"}}, nil},
		{"EANData", dict{"ImageName": "A"}, dict{"ImageName": "A", "EANData": []byte("signed A")}, []string{"A"}},
		{"EANData", nil, dict{"EANData": dict{"A": []byte("signed A"), "Z": []byte("signed Z")}}, []string{"A", "Z"}},
		{"FUDData", dict{"FUDImageList": uint64(1)}, dict{"FUDImageList": []string{"B", "Z"}}, nil},
		{"FUDData", dict{"FUDImageList": false, "ImageName": "Z"}, dict{"ImageName": "Z", "FUDImageData": []byte("signed Z")}, []string{"Z"}},
		{"FUDData", dict{}, dict{"FUDImageData": dict{"B": []byte("signed B"), "Z": []byte("signed Z")}}, []string{"B", "Z"}},
		{"PersonalizedData", dict{"ImageType": "IsiBootEANFirmware", "ImageList": true}, dict{"ImageList": []string{"C"}}, nil},
		{"PersonalizedData", dict{"ImageType": "IsFUDFirmware", "IsRecoveryOS": true, "ImageName": "R"}, dict{"ImageName": "R", "ImageData": []byte("signed R")}, []string{"R"}},
		{"PersonalizedData", dict{"ImageType": "IsFUDFirmware", "IsRecoveryOS": uint64(1)}, dict{"ImageData": dict{"R": []byte("signed R")}}, []string{"R"}},
	}

	for _, test := range tests {
		calls = calls[:0]

		got, err := media.firmwareImages(test.kind, test.args, sign)
		if err != nil || !reflect.DeepEqual(got, test.want) || !slices.Equal(calls, test.signed) {
			t.Fatalf("%s %v: got %v, signed %v: %v", test.kind, test.args, got, calls, err)
		}
	}

	fail := errors.New("bad payload")

	failLast := func(name string, recovery bool) ([]byte, error) {
		if name == "Z" {
			return nil, fail
		}

		return sign(name, recovery)
	}

	got, err := media.firmwareImages("FUDData", nil, failLast)
	if got != nil || !errors.Is(err, fail) || !strings.Contains(err.Error(), "Z") {
		t.Fatal("partial firmware reply", got, err)
	}
}

func TestRestoreEmptyEAN(t *testing.T) {
	media := testRestoreMedia(t)
	media.erase["Manifest"] = dict{"RestoreTrustCache": dict{"Info": dict{"IsFUDFirmware": true}}}

	types := restoreDataTypes()
	if types["EANData"] != false || types["FUDData"] != false || types["PersonalizedData"] != true {
		t.Fatal("wrong firmware capabilities")
	}

	session := restoreSession{started: true, media: media}
	start := ^uint32(0) - 100
	mux := restoreMux{sent: start, acknowledged: start}
	listFlags := []bool{true, false}

	for _, list := range listFlags {
		request := dict{"MsgType": "DataRequestMsg", "DataType": "EANData", "Arguments": dict{"EANImageList": list}}

		body, err := plist.Marshal(request, plist.XMLFormat)
		if err != nil {
			t.Fatal(err)
		}

		frame := make([]byte, 4, 4+len(body))
		binary.BigEndian.PutUint32(frame, uint32(len(body)))

		err = mux.consume(append(frame, body...), &session)
		if err != nil {
			t.Fatal(err)
		}
	}

	wire := mux.outgoing
	replies := []dict{{"EANImageList": []any{}}, {"EANData": dict{}}}

	for _, want := range replies {
		size := binary.BigEndian.Uint32(wire)

		var got dict

		_, err := plist.Unmarshal(wire[4:4+size], &got)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal(got, err)
		}

		wire = wire[4+size:]
	}

	if len(wire) != 0 || len(mux.firmware) != 2 || session.systemTicket != nil {
		t.Fatal("bad empty EAN transfer")
	}

	end := mux.sent + uint32(len(mux.outgoing))
	mux.acknowledgeFirmware(end - 1)

	if len(mux.firmware) != 1 {
		t.Fatal("premature EAN acknowledgement")
	}

	mux.acknowledgeFirmware(end)

	if len(mux.firmware) != 0 {
		t.Fatal("missing cumulative EAN acknowledgement")
	}
}

func TestRestoreFirmwareLimits(t *testing.T) {
	var mux restoreMux

	name := "Ap,SystemVolumeCanonicalMetadata"
	data := bytes.Repeat([]byte{0xab}, plistLimit+1)

	err := mux.enqueue(dict{"FUDImageData": dict{name: data}})
	if err != nil {
		t.Fatal(err)
	}

	var reply dict

	format, err := plist.Unmarshal(mux.outgoing[4:], &reply)
	if err != nil || format != plist.BinaryFormat {
		t.Fatal("large binary firmware reply", err)
	}

	images, _ := reply["FUDImageData"].(dict)

	image, _ := images[name].([]byte)
	if !bytes.Equal(image, data) {
		t.Fatal("corrupt firmware image", name)
	}

	err = mux.consume(binary.BigEndian.AppendUint32(nil, plistLimit+1), &restoreSession{})
	if err == nil {
		t.Fatal("relaxed incoming plist limit")
	}
}

func TestRestoreImageErrors(t *testing.T) {
	session := restoreSession{started: true, media: testRestoreMedia(t), lastCheckpoint: "update_ean"}
	request := dict{"MsgType": "DataRequestMsg", "DataType": "EANData"}

	_, err := session.handle(request)
	if err == nil {
		t.Fatal("treated missing manifest as empty")
	}

	session.media.erase["Manifest"] = dict{"KernelCache": dict{"Info": dict{"IsFUDFirmware": true}}}

	invalidArgs := []any{
		"invalid",
		dict{"EANImageList": "yes"},
		dict{"ImageName": 42},
		dict{"ImageName": "KernelCache"},
		dict{"ImageName": "../a"},
		dict{"IsRecoveryOS": uint64(2)},
	}

	for _, args := range invalidArgs {
		request["Arguments"] = args

		reply, err := session.handle(request)
		if err == nil || reply != nil {
			t.Fatal("accepted", args)
		}
	}

	request["DataType"] = "PersonalizedData"
	invalidTypes := []dict{{}, {"ImageType": "Path"}, {"ImageType": "Is../data"}}

	for _, args := range invalidTypes {
		request["Arguments"] = args

		_, err = session.handle(request)
		if err == nil {
			t.Fatal("accepted", args)
		}
	}

	session.fileData = bootBytes([]byte{1})

	request["DataType"] = "FUDData"
	request["Arguments"] = dict{"FUDImageList": true}

	_, err = session.handle(request)
	if err == nil {
		t.Fatal("overlapping firmware request")
	}
}

func TestRestoreRequestDiagnostics(t *testing.T) {
	session := restoreSession{started: true, lastCheckpoint: "update_ean"}

	request := dict{
		"MsgType":  "DataRequestMsg",
		"DataType": "NextFirmware",
		"DataPort": uint64(54321),
		"Arguments": dict{
			"ImageName":    "Ap,Example",
			"IsRecoveryOS": true,
			"ImageType":    "IsNextFirmware",
			"ApNonce":      []byte("secret"),
			"URL":          "https://private.example/secret",
			"Headers":      dict{"Authorization": "secret"},
			"Values":       []any{"secret"},
			"Token":        strings.Repeat("secret", 4096),
			"Line\nBreak":  "secret",
		},
	}

	_, err := session.handle(request)
	if err == nil {
		t.Fatal("accepted unknown request")
	}

	text := err.Error()
	tokens := []string{"NextFirmware", "update_ean", "54321", "Ap,Example", "IsNextFirmware", "IsRecoveryOS", "<6 bytes>", "<dict 1>", "<array 1>"}

	for _, token := range tokens {
		if !strings.Contains(text, token) {
			t.Fatalf("missing %q in %s", token, text)
		}
	}

	if strings.Contains(text, "secret") || strings.Contains(text, "private.example") || strings.Contains(text, "\n") || len(text) > 640 {
		t.Fatal("unbounded or sensitive diagnostic")
	}

	_, again := session.handle(request)
	if again == nil || again.Error() != text {
		t.Fatal("unstable request summary")
	}
}
