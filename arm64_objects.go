package main

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
)

const (
	restoreAssetBase  = "https://wkms-public.apple.com/fcs-keys/"
	restoreAssetChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_="
	restoreAssetLimit = 1 << 20
)

type image4Envelope struct {
	Magic    string `asn1:"ia5"`
	Payload  asn1.RawValue
	Manifest asn1.RawValue
}

// Only expose the fixed 26C91 members below. A name from restored is
// never a host path or a URL. Firmware digests come from BuildManifest.
// The two version plists and global manifests aren't listed there.
type restoreObject struct {
	offset, packed, size int64
	sha256               string
}

var restoreObjects = map[string]restoreObject{
	"Ap,BaseSystemTrustCache":          {23_941_576_472, 24_368, 26_759, ""},
	"Ap,SystemVolumeCanonicalMetadata": {23_942_664_603, 78_377_253, 79_251_040, ""},
	"Ap,rOSLogo1":                      {24_311_368_767, 192_512, 216_954, ""},
	"Ap,rOSLogo2":                      {24_311_614_713, 128_276, 146_878, ""},
	"DeviceTree":                       {24_145_511_505, 6_555, 6_597, ""},
	"KernelCache":                      {25_707_997_257, 23_293_292, 23_325_952, ""},
	"LLB":                              {24_233_187_834, 347_531, 347_555, ""},
	"RecoveryMode":                     {24_311_252_320, 29_013, 155_804, ""},
	"RestoreTrustCache":                {23_941_603_101, 22_495, 23_455, ""},
	"StaticTrustCache":                 {24_021_042_137, 400_437, 445_897, ""},
	"SystemVolume":                     {24_021_041_926, 140, 229, ""},
	"iBoot":                            {24_307_055_844, 413_237, 413_222, ""},
	"__RestoreVersion__":               {25_275_943_018, 217, 358, "0e01234f8ceb8930abb0ed9172b6505252b42413db6217a77b5f2d2e170dc3f0"},
	"__SystemVersion__":                {25_275_943_284, 298, 603, "c02d66f6a1210cc9152b79156ec5a5c16fffeb43ca4f5dbc4fd87fe1ca0d80be"},
	"AppleLogo":                        {24_233_538_029, 7_259, 8_477, ""},
	"BaseSystemVolume":                 {23_941_576_332, 69, 229, ""},
	"Cryptex1,AppTrustCache":           {23_941_601_041, 1_993, 2_135, ""},
	"Cryptex1,AppVolume":               {23_941_600_906, 68, 229, ""},
	"Cryptex1,RosettaTrustCache":       {23_942_663_240, 1_297, 1_367, ""},
	"Cryptex1,RosettaVolume":           {23_942_663_104, 69, 229, ""},
	"Cryptex1,SystemTrustCache":        {23_942_656_432, 3_197, 3_503, ""},
	"Cryptex1,SystemVolume":            {23_942_656_293, 68, 229, ""},
	"__GlobalManifest__":               {24_070_048_545, 3_214, 4_301, "761ca5e859a02ed0a5e3f5455cc1cf7dd5b0f59c77e468da5bf2864b88e59d56"},
	"__CryptexManifest__":              {24_069_760_811, 2_991, 3_499, "0083ccab79bd49c660bb3f365b777028a8644a037a802f7c741280bf941ef29c"},
}

func (session *restoreSession) object(name string) ([]byte, error) {
	part, ok := restoreObjects[name]
	if !ok {
		return nil, fmt.Errorf("unsupported boot object %.96q", name)
	}

	var raw io.Reader

	if session.media.source == "apple" {
		raw = &appleExtent{ctx: session.ctx, client: mediaClient(), offset: part.offset, end: part.offset + part.packed}
	} else {
		file, err := os.Open(session.media.source)
		if err != nil {
			return nil, err
		}

		defer file.Close()

		raw = io.NewSectionReader(file, part.offset, part.packed)
	}

	reader := flate.NewReader(raw)
	defer reader.Close()

	data := make([]byte, part.size+1)

	count, err := io.ReadFull(reader, data)
	if count != int(part.size) || !isBareUnexpectedEOF(err) {
		return nil, fmt.Errorf("invalid length for restore object %s (%d bytes, %v)", name, count, err)
	}

	data = data[:count]

	if part.sha256 != "" {
		if fmt.Sprintf("%x", sha256.Sum256(data)) != part.sha256 {
			return nil, fmt.Errorf("incorrect %s", name)
		}
	} else {
		manifest, _ := session.media.erase["Manifest"].(dict)
		component, _ := manifest[name].(dict)

		digest, _ := component["Digest"].([]byte)
		sum := sha512.Sum384(data)

		if !bytes.Equal(sum[:], digest) {
			return nil, fmt.Errorf("incorrect %s digest", name)
		}
	}

	return data, nil
}

func (session *restoreSession) signedObject(name string, recovery bool) ([]byte, error) {
	data, err := session.object(name)
	if err != nil {
		return nil, err
	}

	ticket, err := session.ticket(recovery)
	if err != nil {
		return nil, err
	}

	return image4(data, ticket)
}

func (session *restoreSession) bootObject(kind string, args dict) (dict, error) {
	if session.fileData != nil {
		return nil, errors.New("overlapping boot object requests")
	}

	name, _ := args["ImageName"].(string)
	if name == "__GlobalManifest__" && args["GlobalManifestPrefix"] == "cryptex1/" {
		name = "__CryptexManifest__"
	}

	var (
		data []byte
		err  error
	)

	if kind == "PersonalizedBootObjectV3" && restoreObjects[name].sha256 == "" {
		data, err = session.signedObject(name, args["IsRecoveryOS"] == true)
	} else {
		data, err = session.object(name)
	}

	if err != nil {
		return nil, err
	}

	debug("VMApple | serving %s (%d bytes)", name, len(data))

	session.fileName = name
	session.fileData = data

	return session.nextFileData(), nil
}

func (session *restoreSession) nextFileData() dict {
	if len(session.fileData) == 0 {
		session.fileData = nil

		return dict{"FileDataDone": true}
	}

	size := min(len(session.fileData), 8192)
	chunk := session.fileData[:size]
	session.fileData = session.fileData[size:]

	return dict{"FileData": chunk}
}

func (session *restoreSession) policyRequest(args dict) (dict, []byte, error) {
	volumeID, ok := args["Ap,VolumeUUID"].(string)
	if !ok || len(volumeID) != 36 || volumeID[8] != '-' || volumeID[13] != '-' || volumeID[18] != '-' || volumeID[23] != '-' {
		return nil, nil, errors.New("missing or invalid recovery volume UUID")
	}

	volume, err := hex.DecodeString(volumeID[:8] + volumeID[9:13] + volumeID[14:18] + volumeID[19:23] + volumeID[24:])
	if err != nil {
		return nil, nil, err
	}

	data, err := session.ticketIdentity()
	if err != nil {
		return nil, nil, err
	}

	// Recovery policy requests sign the volume and next-stage binding
	// provided by restored, without reusing the root ticket's nonce.
	payload, err := asn1.Marshal(im4p{"IM4P", "lpol", "1.0", []byte{0}})
	if err != nil {
		return nil, nil, err
	}

	hash := sha512.Sum384(payload)

	data["Ap,LocalBoot"] = true
	data["Ap,LocalPolicy"] = dict{"Digest": hash[:], "Trusted": true}
	data["Ap,VolumeUUID"] = volume

	hashes := [...]string{"Ap,NextStageIM4MHash", "Ap,RecoveryOSPolicyNonceHash"}

	for _, key := range hashes {
		value, _ := args[key].([]byte)
		if len(value) != 48 && len(value) != 32 {
			return nil, nil, fmt.Errorf("invalid %s in policy request", key)
		}

		data[key] = value
	}

	return data, payload, nil
}

func (session *restoreSession) recoveryPolicy(args dict) (dict, error) {
	req, payload, err := session.policyRequest(args)
	if err != nil {
		return nil, err
	}

	ticket, err := requestTicket(session.ctx, session.signing, req)
	if err != nil {
		return nil, fmt.Errorf("recovery policy signing: %w", err)
	}

	policy, err := image4(payload, ticket)
	if err != nil {
		return nil, err
	}

	return dict{"Ap,LocalPolicy": policy}, nil
}

// The 26C91 VMApple erase identity has seven IsFirmwarePayload entries.
// LLB travels separately. The legacy array requires iBoot first.
func norData(args dict, ticket []byte, read func(string) ([]byte, error)) (dict, error) {
	names := [...]string{"LLB", "iBoot", "Ap,rOSLogo1", "Ap,rOSLogo2", "AppleLogo", "DeviceTree", "RecoveryMode"}

	var images [len(names)][]byte

	for index, name := range names {
		payload, err := read(name)
		if err != nil {
			return nil, fmt.Errorf("NORData %s: %w", name, err)
		}

		images[index], err = image4(payload, ticket)
		if err != nil {
			return nil, fmt.Errorf("NORData %s: %w", name, err)
		}
	}

	reply := dict{"LlbImageData": images[0]}
	firmware := images[1:]

	// FlashVersion1 selects the dictionary form even when its value is false.
	_, keyed := args["FlashVersion1"]
	if keyed {
		byName := make(dict, len(firmware))

		for index, name := range names[1:] {
			byName[name] = firmware[index]
		}

		reply["NorImageData"] = byName
	} else {
		ordered := make([]any, len(firmware))

		for index, image := range firmware {
			ordered[index] = image
		}

		reply["NorImageData"] = ordered
	}

	debug("VMApple | serving NORData (LLB and %d images, FlashVersion1=%t)", len(firmware), keyed)

	return reply, nil
}

// Preserve the signed IM4P bytes exactly. The IM4M comes from Apple's
// personalization service for this VM and is verified by the guest.
func image4(payload, ticket []byte) ([]byte, error) {
	var object asn1.RawValue

	rest, err := asn1.Unmarshal(payload, &object)

	valid := err == nil && len(rest) == 0 && object.Tag == asn1.TagSequence && object.IsCompound
	if !valid || !bytes.HasPrefix(object.Bytes, []byte("\x16\x04IM4P")) || !isManifest(ticket) {
		return nil, errors.New("invalid Image4 payload or ticket")
	}

	return asn1.Marshal(image4Envelope{
		Magic:    "IMG4",
		Payload:  object,
		Manifest: asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: ticket},
	})
}

// RestoreOS can request a public Apple asset for the encrypted image.
// Restrict this to the 26C91 WKMS service and an opaque asset ID. Do not
// forward guest headers, credentials, query strings, or follow redirects.
func restoreAsset(ctx context.Context, args dict) (dict, error) {
	target, _ := args["RequestURL"].(string)

	key, ok := strings.CutPrefix(target, restoreAssetBase)
	if args["RequestMethod"] != http.MethodGet || !ok || len(key) < 16 || len(key) > 128 || strings.Trim(key, restoreAssetChars) != "" {
		return nil, errors.New("unsupported restore asset destination or method")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, errors.New("invalid Apple asset request")
	}

	resp, err := mediaClient().Do(req)
	if err != nil {
		return nil, errors.New("failed to contact Apple for restore asset")
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching Apple restore asset: HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, restoreAssetLimit+1))
	if err != nil || len(body) == 0 || len(body) > restoreAssetLimit {
		return nil, errors.New("invalid Apple restore asset")
	}

	headers := dict{"Content-Length": strconv.Itoa(len(body))}

	contentType := resp.Header.Get("Content-Type")
	if contentType != "" {
		headers["Content-Type"] = contentType
	}

	return dict{
		"ResponseBody":     body,
		"ResponseBodyDone": true,
		"ResponseHeaders":  headers,
		"ResponseStatus":   uint64(resp.StatusCode),
	}, nil
}
