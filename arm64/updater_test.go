package arm64

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"howett.net/plist"
)

func TestFirmwareUpdaterControl(t *testing.T) {
	session, message := testUpdaterSession(t)
	session.systemTicket = []byte("earlier OS ticket")

	var (
		calls        int
		previousUUID string
		expected     []byte
	)

	transport := restoreTransport(func(req *http.Request) (*http.Response, error) {
		request := checkUpdaterRequest(t, req, session.ecid)

		uuid, _ := request["@UUID"].(string)
		if uuid == "" || uuid == previousUUID {
			t.Fatal("reused signing request")
		}

		previousUUID = uuid
		calls++

		ticket, err := asn1.Marshal(testManifest{Magic: "IM4M", Version: calls})
		if err != nil {
			t.Fatal(err)
		}

		expected = ticket

		reply, err := plist.Marshal(dict{"Cryptex1,Ticket": ticket, "Extra": dict{"Tag": true}}, plist.XMLFormat)
		if err != nil {
			t.Fatal(err)
		}

		body := strings.NewReader("STATUS=0&MESSAGE=SUCCESS&REQUEST_STRING=" + string(reply))

		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body)}, nil
	})

	session.signing = &http.Client{Transport: transport}

	types := [...]string{"FirmwareUpdaterData", "FirmwareUpdaterDataV2"}

	for index, kind := range types {
		message["DataType"] = kind
		wire := restoreFrame(t, message)
		mux := restoreMux{connected: true}

		err := mux.consume(wire[:7], session)
		if err != nil || calls != index || len(mux.outgoing) != 0 {
			t.Fatal("processed partial request", err)
		}

		err = mux.consume(wire[7:], session)
		if err != nil {
			t.Fatal(err)
		}

		if len(mux.outgoing) < 4 || int(binary.BigEndian.Uint32(mux.outgoing)) != len(mux.outgoing)-4 || len(mux.firmware) != 1 {
			t.Fatal("wrong control reply framing")
		}

		var response dict

		_, err = plist.Unmarshal(mux.outgoing[4:], &response)
		if err != nil {
			t.Fatal(err)
		}

		mux.sent = uint32(len(mux.outgoing))
		mux.acknowledge(mux.sent, session)

		if len(mux.firmware) != 0 {
			t.Fatal("missing updater acknowledgement")
		}

		reply := response["FirmwareResponseData"].(dict)
		if !bytes.Equal(reply["Cryptex1,Ticket"].([]byte), expected) || reply["Extra"].(dict)["Tag"] != true {
			t.Fatal("invalid firmware response")
		}

		if calls != index+1 || string(session.systemTicket) != "earlier OS ticket" {
			t.Fatal("updater reused or replaced the OS ticket")
		}
	}
}

func TestFirmwareUpdaterLocalPolicy(t *testing.T) {
	session, message := testUpdaterSession(t)

	args := message["Arguments"].(dict)
	args["DeviceGeneratedTags"] = dict{"ResponseTags": []any{"ApImg4Ticket"}}

	policy := dict{
		"Ap,LocalBoot":                 uint64(1),
		"Ap,LocalPolicy":               dict{"Digest": make([]byte, 48)},
		"Ap,NextStageIM4MHash":         make([]byte, 48),
		"Ap,NextStageCryptex1IM4MHash": make([]byte, 48),
	}

	args["DeviceGeneratedRequest"] = policy

	request, ticket, err := session.cryptexRequest("Cryptex1LocalPolicy", args)
	if err != nil {
		t.Fatal(err)
	}

	if ticket != "ApImg4Ticket" || request["@ApImg4Ticket"] != true || request["@Cryptex1,Ticket"] != nil {
		t.Fatal("wrong local policy ticket")
	}

	if request["Ap,LocalBoot"] != true || request["Ap,NextStageCryptex1IM4MHash"] == nil {
		t.Fatal("invalid local policy request")
	}

	delete(policy, "Ap,NextStageIM4MHash")

	_, _, err = session.cryptexRequest("Cryptex1LocalPolicy", args)
	if err == nil {
		t.Fatal("accepted incomplete policy")
	}
}

func TestFirmwareUpdaterRejectsInvalidRequests(t *testing.T) {
	keys := [...]string{"MessageArgUpdaterName", "MessageArgType", "DeviceGeneratedRequest", "DeviceGeneratedTags", "MessageArgInfo", "ResponseTags", "ApECID", "ApBoardID", "ApSecurityMode"}

	for _, key := range keys {
		t.Run(key, func(t *testing.T) {
			session, message := testUpdaterSession(t)
			args := message["Arguments"].(dict)

			switch key {
			case "ResponseTags":
				args["DeviceGeneratedTags"].(dict)[key] = []any{"private-tag"}
			case "ApECID", "ApBoardID", "ApSecurityMode":
				args["DeviceGeneratedRequest"].(dict)[key] = uint64(55)
			default:
				args[key] = "unsupported"
			}

			transport := restoreTransport(func(*http.Request) (*http.Response, error) {
				t.Fatal("sent invalid request")

				return nil, nil
			})

			session.signing = &http.Client{Transport: transport}

			_, err := session.handle(message)
			if err == nil || !strings.Contains(err.Error(), "install_splat") || strings.Contains(err.Error(), "private-") {
				t.Fatalf("invalid diagnostic: %v", err)
			}
		})
	}

	ticket, err := asn1.Marshal(testManifest{Magic: "IM4M"})
	if err != nil {
		t.Fatal(err)
	}

	_, err = parseTicket([]byte(testTicketReply(t, ticket)), "Cryptex1,Ticket")
	if err == nil {
		t.Fatal("substituted OS ticket for Cryptex")
	}
}

// Protocol 15 sends this on the control connection during install_splat.
func testUpdaterSession(t *testing.T) (*restoreSession, dict) {
	t.Helper()

	session, _ := testSigningSession(t, firmwareNonces{ap: make([]byte, 32), sep: make([]byte, 20), cpfm: productionCPFM})
	session.started = true
	session.lastCheckpoint = "install_splat"
	session.media.erase["Cryptex1,BoardID"] = uint64(32)

	args := dict{
		"MessageArgUpdaterName":         "Cryptex1",
		"MessageArgType":                "FirmwareResponseData",
		"MessageArgUpdaterLoopCount":    uint64(2),
		"MessageForceRepersonalization": true,
		"MessageArgInfo": dict{
			"ApECID":           strconv.FormatInt(int64(session.ecid), 10),
			"ApProductionMode": uint64(0),
			"Cryptex1,BoardID": uint64(1),
			"Nonce":            "private-info",
		},
		"DeviceGeneratedRequest": dict{
			"Cryptex1,Nonce":    []byte{7, 8},
			"ApSecurityMode":    true,
			"@HostPlatformInfo": "private-override",
		},
		"DeviceGeneratedTags": dict{
			"BuildIdentityTags": []any{"Cryptex1,BoardID", "ApChipID", "UniqueBuildID"},
			"ResponseTags":      []any{"Cryptex1,Ticket"},
		},
	}

	return session, dict{"MsgType": "DataRequestMsg", "DataType": "FirmwareUpdaterData", "Arguments": args}
}

func checkUpdaterRequest(t *testing.T, req *http.Request, ecid uint64) dict {
	t.Helper()

	if req.URL.String() != signingURL || req.Method != http.MethodPost {
		t.Fatal("unexpected signing endpoint")
	}

	data, err := io.ReadAll(req.Body)
	if err != nil {
		t.Fatal(err)
	}

	var request dict

	_, err = plist.Unmarshal(data, &request)
	if err != nil {
		t.Fatal(err)
	}

	if request["@Cryptex1,Ticket"] != true || request["@ApImg4Ticket"] != nil {
		t.Fatal("wrong signing ticket")
	}

	if request["ApECID"] != ecid || request["ApChipID"] != uint64(0xfe00) || request["ApProductionMode"] != false || request["ApSecurityMode"] != true {
		t.Fatal("wrong signing identity")
	}

	if request["Cryptex1,BoardID"] != uint64(32) || !bytes.Equal(request["UniqueBuildID"].([]byte), []byte{1, 2}) {
		t.Fatal("incorrect updater build identity")
	}

	if !bytes.Equal(request["Cryptex1,Nonce"].([]byte), []byte{7, 8}) || bytes.Contains(data, []byte("private-")) {
		t.Fatal("incorrect updater field selection")
	}

	return request
}
