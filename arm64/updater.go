package arm64

import (
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"

	"github.com/coalaura/mago/internal/ui"
)

// Protocol 15 sends the Cryptex request after ASR, with its own nonce and
// requested response tags. Never substitute the earlier OS or recovery ticket.
func (session *restoreSession) firmwareUpdater(args dict) (dict, error) {
	if session.media == nil || session.signing == nil || session.ctx == nil {
		return nil, errors.New("firmware personalization outside an install")
	}

	name, _ := args["MessageArgUpdaterName"].(string)
	if name != "Cryptex1" && name != "Cryptex1LocalPolicy" {
		return nil, errors.New("unsupported firmware updater")
	}

	if args["MessageArgType"] != "FirmwareResponseData" {
		return nil, errors.New("unsupported firmware response type")
	}

	request, ticket, err := session.cryptexRequest(name, args)
	if err != nil {
		return nil, err
	}

	loop := requestValue("MessageArgUpdaterLoopCount", args["MessageArgUpdaterLoopCount"])
	force := args["MessageForceRepersonalization"] == true

	ui.Debug("VMApple | %s requesting %s (%d fields, loop=%s, force=%t)", name, ticket, len(request), loop, force)

	// Every request, including forced repersonalization, gets a fresh TSS
	// transaction. The firmware response is one plist on the control channel.
	reply, err := requestPersonalization(session.ctx, session.signing, request, ticket)
	if err != nil {
		return nil, fmt.Errorf("%s personalization: %w", name, err)
	}

	ui.Debug("VMApple | %s received %s (%d bytes, %d response fields)", name, ticket, len(reply[ticket].([]byte)), len(reply))

	session.monitor.advance()

	return dict{"FirmwareResponseData": reply}, nil
}

func (session *restoreSession) cryptexRequest(name string, args dict) (dict, string, error) {
	info, hasInfo := args["MessageArgInfo"].(dict)
	generated, _ := args["DeviceGeneratedRequest"].(dict)
	tags, hasTags := args["DeviceGeneratedTags"].(dict)

	if !hasInfo || !hasTags || len(info) > 64 || len(generated) == 0 || len(generated) > 128 {
		return nil, "", errors.New("invalid device-generated updater request")
	}

	build, err := updaterTags(tags, "BuildIdentityTags")
	if err != nil {
		return nil, "", err
	}

	responses, err := updaterTags(tags, "ResponseTags")
	if err != nil {
		return nil, "", err
	}

	request, err := session.ticketIdentity()
	if err != nil {
		return nil, "", err
	}

	// Merge the requested identity fields between the device info and
	// generated values. Only copy fields used by this updater into TSS.
	params := make(dict, len(info)+len(build)+len(generated))
	maps.Copy(params, info)

	for _, key := range build {
		value := session.media.erase[key]
		if value != nil {
			params[key] = value
		}
	}

	maps.Copy(params, generated)

	err = session.updaterIdentity(request, params)
	if err != nil {
		return nil, "", err
	}

	ticket := "Cryptex1,Ticket"

	if name == "Cryptex1LocalPolicy" || params["Ap,LocalPolicy"] != nil {
		ticket = "ApImg4Ticket"
		err = cryptexPolicy(request, params)
	} else {
		err = cryptexFields(request, params)
	}

	if err != nil {
		return nil, "", err
	}

	if len(responses) != 0 && responses[0] != ticket {
		return nil, "", fmt.Errorf("unexpected updater response tag for %s (expected %s)", name, ticket)
	}

	ui.Debug("VMApple | %s identity tags=%d, generated fields=%d, response tags=%d, production=%t, security=%t", name, len(build), len(generated), len(responses), request["ApProductionMode"], request["ApSecurityMode"])

	return request, ticket, nil
}

// Identity comes from the current VM and the pinned erase build. A
// different ECID, board or chip must never be signed by this session.
func (session *restoreSession) updaterIdentity(request, params dict) error {
	chip := params["ApChipId"]
	if chip != nil && !sameUpdaterID(chip, request["ApChipID"].(uint64)) {
		return errors.New("updater identity mismatch for ApChipId")
	}

	identifiers := [...]string{"ApECID", "ApChipID", "ApBoardID", "ApSecurityDomain"}

	for _, key := range identifiers {
		value := params[key]
		if value != nil && !sameUpdaterID(value, request[key].(uint64)) {
			return fmt.Errorf("updater identity mismatch for %s", key)
		}
	}

	modes := [...]string{"ApProductionMode", "ApSecurityMode"}

	for _, key := range modes {
		if params[key] == nil {
			continue
		}

		flag, err := updaterFlag(params[key])
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}

		request[key] = flag
	}

	if params["UniqueBuildID"] != nil {
		buildID, _ := session.media.erase["UniqueBuildID"].([]byte)
		if len(buildID) == 0 {
			return errors.New("missing updater build ID")
		}

		request["UniqueBuildID"] = buildID
	}

	return nil
}

func cryptexFields(request, params dict) error {
	delete(request, "@ApImg4Ticket")
	request["@Cryptex1,Ticket"] = true

	found := false

	for key, value := range params {
		if strings.HasPrefix(key, "Cryptex1") {
			request[key] = value
			found = true
		}
	}

	if !found {
		return errors.New("missing Cryptex1 fields")
	}

	return nil
}

func cryptexPolicy(request, params dict) error {
	local, err := updaterFlag(params["Ap,LocalBoot"])
	policy, ok := params["Ap,LocalPolicy"].(dict)

	if err != nil || !ok || len(policy) == 0 {
		return errors.New("invalid Cryptex1 local policy")
	}

	request["Ap,LocalBoot"] = local
	request["Ap,LocalPolicy"] = policy

	fields := [...]string{"Ap,NextStageIM4MHash", "Ap,NextStageCryptex1IM4MHash", "Ap,RecoveryOSPolicyNonceHash", "Ap,VolumeUUID", "ApNonce"}

	for _, key := range fields {
		if params[key] == nil && key != "Ap,NextStageIM4MHash" {
			continue
		}

		data, _ := params[key].([]byte)
		if len(data) == 0 || len(data) > 64 {
			return fmt.Errorf("invalid %s in Cryptex1 local policy", key)
		}

		request[key] = data
	}

	return nil
}

func updaterTags(tags dict, key string) ([]string, error) {
	if tags[key] == nil {
		return nil, nil
	}

	list, ok := tags[key].([]any)
	if !ok || len(list) > 64 {
		return nil, fmt.Errorf("invalid updater %s", key)
	}

	names := make([]string, len(list))

	for index, value := range list {
		name, ok := value.(string)
		if !ok || name == "" || len(name) > 96 || strings.Trim(name, requestSelectorChars) != "" {
			return nil, fmt.Errorf("invalid updater %s entry", key)
		}

		names[index] = name
	}

	return names, nil
}

// AuthInstall can represent the production and security flags as CFNumbers.
func updaterFlag(value any) (bool, error) {
	switch value {
	case true, uint64(1), int64(1):
		return true, nil
	case false, uint64(0), int64(0):
		return false, nil
	default:
		return false, errors.New("invalid updater mode")
	}
}

// A 64-bit ECID can be printed as a negative CFNumber. Compare its
// bit pattern with the current VM and always send the canonical uint64.
func sameUpdaterID(value any, want uint64) bool {
	switch data := value.(type) {
	case uint64:
		return data == want
	case int64:
		return uint64(data) == want
	case string:
		if strings.HasPrefix(data, "-") {
			number, err := strconv.ParseInt(data, 10, 64)

			return err == nil && uint64(number) == want
		}

		number, err := strconv.ParseUint(data, 0, 64)

		return err == nil && number == want
	default:
		return false
	}
}
