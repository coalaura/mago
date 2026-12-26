package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	requestSelectorChars = firmwareTypeChars + "_-., ()"
	requestArgumentLimit = 16
	transferErrorFormat  = "%w (ASR port=%d, acknowledged=%d/%d, read=%d, URLAsset replies=%d/%d, checkpoint=%.100q)"
)

func (session *restoreSession) requestError(message dict, err error) error {
	kind, _ := message["DataType"].(string)
	port := "control"

	value := message["DataPort"]
	if value != nil && value != uint64(0) {
		port = requestValue("DataPort", value)
	}

	args := requestArguments(message["Arguments"])

	return fmt.Errorf("%w (checkpoint=%.100q, DataType=%.100q, DataPort=%s, Arguments=%s)", err, session.lastCheckpoint, kind, port, args)
}

func (session *restoreSession) transferError(err error) error {
	image := session.asr
	if image == nil {
		return err
	}

	return fmt.Errorf(transferErrorFormat, err, image.remote, image.acked, image.size, image.offset, session.assetReplies, session.assetRequests, session.lastCheckpoint)
}

// Restore requests may contain nonces, tickets, asset URLs and headers.
// Show the structure and protocol selectors without dumping the plist.
func requestValue(key string, value any) string {
	switch data := value.(type) {
	case bool:
		return strconv.FormatBool(data)
	case uint64:
		switch key {
		case "DataPort", "IsRecoveryOS", "EANImageList", "FUDImageList", "ImageList", "FirmwareUpdaterVersion":
			return strconv.FormatUint(data, 10)
		}

		return "<integer>"
	case string:
		switch key {
		case "ImageType", "ImageName", "Variant", "FirmwareUpdaterName", "RequestMethod":
			if len(data) <= 80 && strings.Trim(data, requestSelectorChars) == "" {
				return strconv.Quote(data)
			}
		}

		return fmt.Sprintf("<string %d>", len(data))
	case []byte:
		return fmt.Sprintf("<%d bytes>", len(data))
	case dict:
		return fmt.Sprintf("<dict %d>", len(data))
	case []any:
		return fmt.Sprintf("<array %d>", len(data))
	default:
		return fmt.Sprintf("<%T>", value)
	}
}

func requestArguments(value any) string {
	args, ok := value.(dict)
	if !ok || len(args) > 64 {
		return requestValue("", value)
	}

	keys := make([]string, 0, len(args))

	for key := range args {
		keys = append(keys, key)
	}

	slices.Sort(keys)

	var summary strings.Builder

	count := min(len(keys), requestArgumentLimit)
	summary.Grow(2 + count*32)

	summary.WriteByte('{')

	for index, key := range keys[:count] {
		if index > 0 {
			summary.WriteString(", ")
		}

		fmt.Fprintf(&summary, "%.48q=%s", key, requestValue(key, args[key]))
	}

	if len(keys) > count {
		fmt.Fprintf(&summary, ", ... %d more", len(keys)-count)
	}

	summary.WriteByte('}')

	return summary.String()
}
