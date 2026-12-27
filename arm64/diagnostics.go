package arm64

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	requestSelectorChars = firmwareTypeChars + "_-., ()"
	requestArgumentLimit = 16
	requestErrorFormat   = "%w (checkpoint=%.100q, MsgType=%.100q, DataType=%.100q, DataPort=%s, Arguments=%s)"
	transferErrorFormat  = "%w (%s%s, async requests=%d, waits=%d, checkpoint=%.100q)"
	assetStatsFormat     = "URLAsset requests=%d queued=%d sent=%d acknowledged=%d"
	resetDetailFormat    = "port %d (local %d, flags=%#x seq=%d expected=%d ack=%d previous=%d sent=%d unsent=%d in-flight=%d reason=%q size=%d)"
)

var resetReasons = [...]string{
	"connection refused",
	"connection reset",
	"broken pipe",
	"timed out",
	"amnesia",
	"overflow",
	"closed",
	"aborted",
	"disconnect",
	"eof",
}

func (session *restoreSession) requestError(message dict, err error) error {
	messageType, _ := message["MsgType"].(string)
	dataType, _ := message["DataType"].(string)
	port := "control"

	value := message["DataPort"]
	if value != nil && value != uint64(0) {
		port = requestValue("DataPort", value)
	}

	args := requestArguments(message["Arguments"])

	return fmt.Errorf(requestErrorFormat, err, session.lastCheckpoint, messageType, dataType, port, args)
}

func (session *restoreSession) assetStats() string {
	return fmt.Sprintf(assetStatsFormat, session.assetRequests, session.assetQueued, session.assetSent, session.assetAcked)
}

func (session *restoreSession) transferError(err error) error {
	if len(session.services) == 0 && session.assetRequests == 0 {
		return err
	}

	var progress strings.Builder

	progress.Grow(64 * len(session.services))

	for _, service := range session.services {
		image := service.image
		if image != nil {
			fmt.Fprintf(&progress, "ASR port=%d, acknowledged=%d/%d, read=%d, ", image.remote, image.acked, image.size, image.offset)
		} else {
			inFlight := service.sent - service.acknowledged

			fmt.Fprintf(&progress, "%s port=%d, unsent=%d, in-flight=%d, ", service.serviceName(), service.replyPort, len(service.outgoing), inFlight)
		}
	}

	return fmt.Errorf(transferErrorFormat, err, progress.String(), session.assetStats(), session.asyncRequests, session.asyncWaits, session.lastCheckpoint)
}

// A reset can carry arbitrary guest data. Classify known reasons without
// echoing URLs, opaque IDs, control characters or binary plist contents.
func resetReason(data []byte) string {
	if len(data) == 0 {
		return "none"
	}

	text := strings.ToLower(string(data[:min(len(data), 128)]))

	for _, reason := range resetReasons {
		if strings.Contains(text, reason) {
			return reason
		}
	}

	return "unrecognized"
}

// Restore requests may contain nonces, tickets, asset URLs and headers.
// Show the structure and protocol selectors without dumping the plist.
func requestValue(key string, value any) string {
	switch data := value.(type) {
	case bool:
		return strconv.FormatBool(data)
	case uint64:
		switch key {
		case "DataPort", "IsRecoveryOS", "EANImageList", "FUDImageList", "ImageList", "FirmwareUpdaterVersion", "MessageArgUpdaterLoopCount", "DataChunkSize":
			return strconv.FormatUint(data, 10)
		}

		return "<integer>"
	case string:
		switch key {
		case "ImageType", "ImageName", "Variant", "FirmwareUpdaterName", "RequestMethod", "MessageArgUpdaterName", "MessageArgType":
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
