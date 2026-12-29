package arm64

import (
	"compress/flate"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"howett.net/plist"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/ui"
)

// These are the deflated BuildManifest.plist bytes in the same pinned
// UniversalMac IPSW as restoreParts. Authenticate before parsing paths.
const (
	manifestOffset = 23_927_524_139
	manifestPacked = 1_813_074
	manifestSize   = 36_513_175
	manifestSHA    = "c041140b13e70c8619aa6cddd5ec73adc9bcae198af2b1c9c48527b915fe2182"
)

const maxTrailingRestoreMessages = 64
const dcrtDiagnostic = "[0]LD(Internal error.)[1]LD(Unsupported certificate type: 1.)"

type dict = map[string]any

type buildManifest struct {
	ProductBuildVersion string
	BuildIdentities     []dict
}

type restoreMedia struct {
	erase, recovery dict
	source          string
}

type restoreSession struct {
	trace                                    *provisioningTrace
	dcrtComplete, dcrtDetail, cleanupWarning bool
	experimentalPolicy                       bool
	normalReplies                            int
	normalRequests, recoveryRequests         int

	purple                       *purpleProxy
	fileName                     string
	fileData                     *bootStream
	services                     []*restoreMux
	asyncRequests, asyncWaits    int
	assetRequests, assetQueued   int
	assetSent, assetAcked        int
	download                     *http.Client
	ctx                          context.Context
	ecid                         uint64
	nonces                       firmwareNonces
	bootNonce                    [8]byte
	signing                      *http.Client
	version                      string
	systemTicket, recoveryTicket []byte
	serial                       string
	media                        *restoreMedia
	started, finished            bool
	trailingMessages             int
	monitor                      *restoreMonitor
	lastOperation, lastPercent   uint64
	lastCheckpoint               string
	checkpointComplete           bool
	failure                      string
}

func (session *restoreSession) downloadClient() *http.Client {
	if session.download == nil {
		session.download = mediaClient()
	}

	return session.download
}

func (session *restoreSession) start(response dict) (dict, error) {
	restored := response["Type"] == "com.apple.mobile.restored" && response["Result"] == "Success"
	machine := response["HardwareModel"] == "VMA2MACOSAP" && response["SerialNumber"] == session.serial

	if !restored || !machine || response["RestoreProtocolVersion"] != uint64(15) {
		return nil, errors.New("unexpected restored identity, serial or protocol version")
	}

	ui.Debug("VMApple | com.apple.mobile.restored, protocol 15 (USBMux v2)")

	if session.media == nil {
		session.finished = true

		return nil, nil
	}

	info := session.media.erase["Info"].(dict)
	dataTypes := restoreDataTypes()

	if session.experimentalPolicy {
		dataTypes["RestoreLocalPolicy"] = true
	}

	// Protocol 15 marks optional types with true. Required types must
	// also be present, including the status and provisioning vocabulary.
	opts := dict{
		"UUID":                         host.UUID(),
		"AuthInstallRestoreBehavior":   "Erase",
		"AuthInstallRecoveryOSVariant": info["MacOSVariant"],
		"CreateFilesystemPartitions":   true,
		"FormatForAPFS":                true,
		"FitSystemPartitionToContent":  true,
		"AddSystemPartitionPadding":    true,
		"SystemPartitionSize":          info["MinimumSystemPartition"],
		"FlashNOR":                     true,
		"ShouldRestoreSystemImage":     true,
		"SystemImage":                  true,
		"SystemImageFormat":            "AEAWrappedDiskImage",
		"RootToInstall":                false,
		"InstallRecoveryOS":            true,
		"RecoveryOSUnpack":             true,
		"MacOSSwapPerformed":           true,
		"MacOSVariantPresent":          true,
		"AllowUntetheredRestore":       false,
		"AutoBootDelay":                uint64(0),
		"SkipPreflightPersonalization": false,
		"SupportedDataTypes":           dataTypes,
		// Protocol 15 negotiates async services separately, including types
		// for hardware absent from VirtualMac.
		"SupportedAsyncDataTypes": dict{
			"BasebandData":               false,
			"RecoveryOSASRImage":         false,
			"StreamedImageDecryptionKey": false,
			"SystemImageData":            false,
			"URLAsset":                   true,
		},
		"SupportedMessageTypes": dict{
			"AsyncDataRequestMsg":    true,
			"AsyncWait":              true,
			"MsgType":                false,
			"StatusMsg":              false,
			"DataRequestMsg":         false,
			"ProgressMsg":            false,
			"CheckpointMsg":          true,
			"PreviousRestoreLogMsg":  false,
			"ReceivedFinalStatusMsg": false,
			"ProvisioningInfo":       false,
			"ProvisioningAck":        false,
			"ProvisioningStatusMsg":  false,
			"BBUpdateStatusMsg":      false,
		},
	}

	ui.Debug("VMApple | StartRestore offering AsyncDataRequestMsg and AsyncWait (%s)", opts["SystemImageFormat"])
	ui.Debug("VMApple | SupportedAsyncDataTypes=%v", opts["SupportedAsyncDataTypes"])

	// A data type is supported if its key is present, even when its value is false.
	_, hasRestorePolicy := dataTypes["RestoreLocalPolicy"]
	_, hasRecoveryPolicy := dataTypes["RecoveryOSLocalPolicy"]
	ui.Debug("VMApple | StartRestore capabilities RestoreLocalPolicy=%t RecoveryOSLocalPolicy=%t", hasRestorePolicy, hasRecoveryPolicy)

	session.started = true
	session.monitor.advance()

	if !ui.Quiet {
		ui.Log.Stepln("Requesting an erase install on the new ARM64 disks")
	}

	return dict{
		"Label":                  "mago",
		"Request":                "StartRestore",
		"RestoreProtocolVersion": uint64(15),
		"RestoreOptions":         opts,
	}, nil
}

// Recognize the repeated DCRT diagnostic only after a completed checkpoint
// with an explicit success result. The USBMux final ACK is still mandatory.
func (session *restoreSession) repeatedDCRT(name string, complete bool, result, detail any) bool {
	if name != "cleanup_send_final_status" || !complete || !zeroStatus(result) || detail != dcrtDiagnostic {
		return false
	}

	if !session.dcrtComplete || session.cleanupWarning {
		return false
	}

	return session.dcrtDetail || session.trace != nil && session.trace.continuedDCRT.Load()
}

// restored can report cleanup while ReceivedFinalStatusMsg is in flight.
func (session *restoreSession) handleTrailingMessage(kind string, message dict) error {
	session.trailingMessages++

	if !session.started || session.trailingMessages > maxTrailingRestoreMessages {
		return fmt.Errorf("unexpected %.80q after restore completion (message %d)", kind, session.trailingMessages)
	}

	ui.Debug("VMApple | draining final restore status, message %d %.80q", session.trailingMessages, kind)

	if kind == "CheckpointMsg" {
		name := message["CHECKPOINT_NAME"]
		complete := statusField(message["CHECKPOINT_COMPLETE"])
		result := statusField(message["CHECKPOINT_RESULT"])
		status := statusField(message["Status"])
		amrError := statusField(message["AMRError"])
		restoreError := statusField(message["Error"])
		hasDetail := message["CHECKPOINT_ERROR"] != nil

		ui.Debug("VMApple | trailing checkpoint name=%.100q complete=%s result=%s status=%s AMRError=%s error=%s detail=%t", name, complete, result, status, amrError, restoreError, hasDetail)
	}

	statusKeys := [...]string{"AMRError", "Error", "Status", "CHECKPOINT_RESULT"}

	for _, key := range statusKeys {
		if value, ok := message[key]; ok && !zeroStatus(value) {
			return fmt.Errorf("restore failed after final status (%.80q, %s=%.100v)", kind, key, value)
		}
	}

	switch kind {
	case "CheckpointMsg":
		name, _ := message["CHECKPOINT_NAME"].(string)
		rawComplete, hasComplete := message["CHECKPOINT_COMPLETE"]
		complete, validComplete := rawComplete.(bool)

		if name == "" || hasComplete && !validComplete {
			return errors.New("invalid checkpoint after final restore status")
		}

		if detail, exists := message["CHECKPOINT_ERROR"]; exists && detail != "" {
			if !session.repeatedDCRT(name, complete, message["CHECKPOINT_RESULT"], detail) {
				return fmt.Errorf("late restore checkpoint %.100q failed: %.240v", name, detail)
			}

			session.cleanupWarning = true
			fmt.Fprintln(os.Stderr, "VMApple | WARNING final cleanup explicitly succeeded with repeated DCRT diagnostic (unsupported type 1). Waiting for transport acknowledgement.")
		}

		ui.Debug("VMApple | final checkpoint %.100q complete=%t", name, complete)
	case "ProgressMsg":
		if percent, ok := message["Progress"].(uint64); !ok || percent > 100 {
			return errors.New("invalid progress after final restore status")
		}
	case "PreviousRestoreLogMsg", "AsyncWait":
		// Informational only. No new work or response after StatusMsg.
	case "StatusMsg":
		// An identical success does not generate a second acknowledgement.
		if !zeroStatus(message["Status"]) {
			return errors.New("missing status in repeated final restore message")
		}
	default:
		return fmt.Errorf("unexpected message %.80q after final restore status", kind)
	}

	return nil
}

func (session *restoreSession) handle(message dict) (dict, error) {
	kind, _ := message["MsgType"].(string)

	if session.finished {
		return nil, session.handleTrailingMessage(kind, message)
	}

	if !session.started {
		return session.start(message)
	}

	switch kind {
	case "ProgressMsg":
		percent, ok := message["Progress"].(uint64)
		if !ok || percent > 100 {
			return nil, nil
		}

		operation, _ := message["Operation"].(uint64)
		if operation != session.lastOperation || percent > session.lastPercent {
			session.lastOperation = operation
			session.lastPercent = percent
			session.monitor.advance()
		}

		if !ui.Quiet {
			ui.Log.Subf("Restore operation %d  %d%%\n", operation, percent)
		}
	case "CheckpointMsg":
		name, _ := message["CHECKPOINT_NAME"].(string)
		complete, _ := message["CHECKPOINT_COMPLETE"].(bool)

		if name != "" && (name != session.lastCheckpoint || complete && !session.checkpointComplete) {
			session.lastCheckpoint = name
			session.checkpointComplete = complete
			session.monitor.advance()
		}

		// plist decodes negative checkpoint results as int64.
		result, signed := message["CHECKPOINT_RESULT"].(int64)
		if !signed {
			unsigned, _ := message["CHECKPOINT_RESULT"].(uint64)
			result = int64(unsigned)
		}

		if complete && result != 0 && session.failure == "" {
			detail, _ := message["CHECKPOINT_ERROR"].(string)
			session.failure = fmt.Sprintf("%.100q (%d) %.240q", name, result, detail)
		}

		switch name {
		case "create_production_ucrt", "create_production_dcrt":
			if !complete {
				session.purple.provision(name)

				break
			}

			session.purple.provisionEnd(name)
			session.purple.report(name + "_end")
			ui.Debug("VMApple | certificate checkpoint %s result=%s detail=%t", name, statusField(message["CHECKPOINT_RESULT"]), message["CHECKPOINT_ERROR"] != nil)

			if name == "create_production_dcrt" {
				session.dcrtComplete = zeroStatus(message["CHECKPOINT_RESULT"])
				session.dcrtDetail = message["CHECKPOINT_ERROR"] == dcrtDiagnostic
			}
		case "generate_default_local_policy", "macos_create_recovery_local_policy":
			if complete {
				ui.Debug("VMApple | %s checkpoint result=%s normal_requests=%d recovery_requests=%d (a skipped step can also return success)", name, statusField(message["CHECKPOINT_RESULT"]), session.normalRequests, session.recoveryRequests)
			}
		}

		if !complete && !ui.Quiet {
			ui.Log.Subf("Restore checkpoint %.100q\n", name)
		}
	case "ProvisioningInfo":
		return dict{"MsgType": "ProvisioningAck"}, nil
	case "PreviousRestoreLogMsg", "BBUpdateStatusMsg", "ProvisioningStatusMsg":
		ui.Debug("VMApple | %s", kind)
	case "StatusMsg":
		if session.fileData != nil {
			return nil, errors.New("incomplete restore object transfer")
		}

		status := message["Status"]

		if session.failure != "" {
			return nil, fmt.Errorf("restore failed at %s (status %v)", session.failure, status)
		}

		amr, hasAMR := message["AMRError"]
		detail, hasError := message["Error"]

		amrFailed := hasAMR && !zeroStatus(amr)
		detailFailed := hasError && !zeroStatus(detail)

		if !zeroStatus(status) || amrFailed || detailFailed {
			return nil, fmt.Errorf("restore failed (status %v, AMRError %v, Error %.240v)", status, amr, detail)
		}

		if len(session.services) != 0 {
			service := session.services[0]
			_, port := service.ports()

			return nil, fmt.Errorf("restore completed before %s transfer on guest port %d", service.serviceName(), port)
		}

		if session.assetAcked != session.assetRequests {
			return nil, errors.New("restore completed before URLAsset acknowledgement")
		}

		session.finished = true

		ui.Debug("VMApple | accepted final restore status, awaiting acknowledgement")

		return dict{"MsgType": "ReceivedFinalStatusMsg"}, nil
	case "AsyncWait":
		// AsyncWait is advisory. Data ports stay active without a plist reply.
		session.asyncWaits++

		ui.Debug("VMApple | AsyncWait %d (%d outstanding transfers, checkpoint=%.100q)", session.asyncWaits, len(session.services), session.lastCheckpoint)
	case "DataRequestMsg", "AsyncDataRequestMsg":
		if kind == "AsyncDataRequestMsg" {
			session.asyncRequests++
		}

		reply, err := session.dataRequest(message)
		if err != nil {
			return nil, session.requestError(message, err)
		}

		return reply, nil
	default:
		return nil, session.requestError(message, fmt.Errorf("unsupported restored message %.100q", kind))
	}

	return nil, nil
}

func (session *restoreSession) dataRequest(message dict) (dict, error) {
	kind, _ := message["MsgType"].(string)
	name, _ := message["DataType"].(string)

	if name == "RestoreLocalPolicy" || name == "RecoveryOSLocalPolicy" {
		ui.Debug("VMApple | %s requested %s (checkpoint=%.100q)", kind, name, session.lastCheckpoint)
	}

	args, ok := message["Arguments"].(dict)
	if !ok && message["Arguments"] != nil {
		return nil, errors.New("invalid restore request arguments")
	}

	switch name {
	case "RestoreLocalPolicy":
		// Keep identifiers and nonce contents out of the diagnostics.
		session.normalRequests++
		_, hasVolumeUUID := args["Ap,VolumeUUID"].(string)
		nextStageHash, _ := args["Ap,NextStageIM4MHash"].([]byte)
		recoveryNonceHash, _ := args["Ap,RecoveryOSPolicyNonceHash"].([]byte)
		localNonceHash, _ := args["Ap,LocalPolicyNonceHash"].([]byte)
		ui.Debug("VMApple | RestoreLocalPolicy schema arguments=%d volume_uuid=%t next_hash_bytes=%d recovery_nonce_bytes=%d local_nonce_bytes=%d", len(args), hasVolumeUUID, len(nextStageHash), len(recoveryNonceHash), len(localNonceHash))

		if !session.experimentalPolicy {
			return nil, errors.New(`unsupported restore request "RestoreLocalPolicy": experimental provisioning disabled`)
		}

		if kind != "DataRequestMsg" {
			return nil, errors.New("RestoreLocalPolicy requires a synchronous request")
		}
	case "RecoveryOSLocalPolicy":
		session.recoveryRequests++
	case "SystemImageData", "RecoveryOSASRImage", "URLAsset", "BootabilityBundle", "BootabilityBundleV2":
		port, err := session.servicePort(message, name)
		if err != nil {
			return nil, err
		}

		ui.Debug("VMApple | %s %s (DataPort=%d, checkpoint=%.100q)", kind, name, port, session.lastCheckpoint)

		switch name {
		case "URLAsset":
			return session.serveAsset(port, args, kind == "AsyncDataRequestMsg")
		case "BootabilityBundle", "BootabilityBundleV2":
			return nil, session.serveBootability(port, name)
		default:
			return nil, session.startASR(port)
		}
	}

	if kind == "AsyncDataRequestMsg" {
		return nil, errors.New("unsupported async restore request")
	}

	if message["DataPort"] != nil && message["DataPort"] != uint64(0) {
		return nil, fmt.Errorf("unsupported restore request %.100q on separate data port", name)
	}

	if _, ok := firmwareGroups[name]; ok {
		if session.fileData != nil {
			return nil, errors.New("firmware request during boot object transfer")
		}

		return session.media.firmwareImages(name, args, session.signedObject)
	}

	switch name {
	case "FirmwareUpdaterData", "FirmwareUpdaterDataV2":
		if session.fileData != nil {
			return nil, errors.New("firmware updater during boot object transfer")
		}

		return session.firmwareUpdater(args)
	case "NORData":
		if session.fileData != nil {
			return nil, errors.New("NORData during boot object transfer")
		}

		ticket, err := session.ticket(false)
		if err != nil {
			return nil, fmt.Errorf("NORData: %w", err)
		}

		return norData(args, ticket, session.object)
	case "SourceBootObjectV4", "SourceBootObjectV5", "PersonalizedBootObjectV3":
		return session.bootObject(name, args)
	case "RestoreLocalPolicy":
		return session.normalPolicy(args)
	case "RecoveryOSLocalPolicy":
		return session.recoveryPolicy(args)
	case "KernelCache", "DeviceTree", "SystemImageRootHash", "SystemImageCanonicalMetadata":
		key := name

		switch name {
		case "SystemImageRootHash":
			key = "SystemVolume"
		case "SystemImageCanonicalMetadata":
			key = "Ap,SystemVolumeCanonicalMetadata"
		}

		obj, err := session.signedObject(key, false)
		if err != nil {
			return nil, err
		}

		return dict{name + "File": obj}, nil
	case "RecoveryOSRootTicketData", "RootTicket":
		ticket, err := session.ticket(name == "RecoveryOSRootTicketData")
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}

		return dict{"RootTicketData": ticket}, nil
	case "BuildIdentityDict":
		identity := session.media.erase

		if args["IsRecoveryOS"] == true {
			identity = session.media.recovery
		}

		variant, _ := args["Variant"].(string)
		if variant == "" {
			variant = "Erase"
		}

		ui.Debug("VMApple | serving %s (%s)", name, variant)

		return dict{"BuildIdentityDict": identity, "Variant": variant}, nil
	default:
		return nil, fmt.Errorf("unsupported restore request %.100q", name)
	}
}

func (session *restoreSession) restoreResult(protocolErr, childErr error) error {
	if protocolErr == nil {
		return childErr
	}

	// A stopped VP prints its diagnostic to stderr and closes the pipe.
	// Only a transport read failure can be a symptom of that exit.
	if childErr == nil || !errors.Is(protocolErr, errRestoreRead) {
		return protocolErr
	}

	if session.lastCheckpoint == "" {
		return childErr
	}

	return fmt.Errorf("exited at restore checkpoint %.100q: %w", session.lastCheckpoint, childErr)
}

func loadRestoreMedia(ctx context.Context, source string) (*restoreMedia, error) {
	var compressed io.Reader

	if source == "apple" {
		client := mediaClient()
		compressed = &appleExtent{ctx: ctx, client: client, offset: manifestOffset, end: manifestOffset + manifestPacked}
	} else {
		file, err := os.Open(source)
		if err != nil {
			return nil, err
		}

		defer file.Close()
		compressed = io.NewSectionReader(file, manifestOffset, manifestPacked)
	}

	stream := flate.NewReader(compressed)
	defer stream.Close()

	data, err := io.ReadAll(io.LimitReader(stream, manifestSize+1))
	if err != nil {
		return nil, err
	}

	if len(data) != manifestSize || fmt.Sprintf("%x", sha256.Sum256(data)) != manifestSHA {
		return nil, errors.New("incorrect 26C91 BuildManifest.plist")
	}

	var manifest buildManifest

	_, err = plist.Unmarshal(data, &manifest)
	if err != nil {
		return nil, err
	}

	if manifest.ProductBuildVersion != IPSWBuild {
		return nil, errors.New("unexpected IPSW build")
	}

	media, err := selectIdentities(manifest.BuildIdentities)
	if err != nil {
		return nil, err
	}

	media.source = source

	return media, nil
}

func selectIdentities(identities []dict) (*restoreMedia, error) {
	media := &restoreMedia{}

	for _, identity := range identities {
		info, _ := identity["Info"].(dict)
		if identity["ApChipID"] != "0xFE00" || identity["ApBoardID"] != "0x20" || info["DeviceClass"] != "vma2macosap" {
			continue
		}

		if info["RestoreBehavior"] != "Erase" || info["BuildNumber"] != IPSWBuild {
			continue
		}

		switch info["Variant"] {
		case "Customer Erase Install (IPSW)":
			if media.erase != nil {
				return nil, errors.New("ambiguous VMApple erase identity")
			}

			media.erase = identity
		case "macOS Customer":
			if media.recovery != nil {
				return nil, errors.New("ambiguous VMApple recovery identity")
			}

			media.recovery = identity
		}
	}

	if media.erase == nil || media.recovery == nil {
		return nil, errors.New("missing VMApple erase or recovery identity")
	}

	return media, nil
}

func machineECID(dir string) (uint64, error) {
	data, err := os.ReadFile(filepath.Join(dir, "ecid"))
	if err != nil {
		return 0, err
	}

	return strconv.ParseUint(strings.TrimSpace(string(data)), 16, 64)
}

func newRestoreSession(dir string, media *restoreMedia, signing *http.Client, version string) (*restoreSession, error) {
	ecid, err := machineECID(dir)
	if err != nil {
		return nil, err
	}

	return &restoreSession{
		ecid:    ecid,
		serial:  fmt.Sprintf("VM%010X", ecid&0xffffffffff),
		media:   media,
		signing: signing,
		version: version,
	}, nil
}

func restoreDataPort(message dict) (uint16, bool) {
	value := message["DataPort"]
	if value == nil {
		return 0, true
	}

	port, ok := value.(uint64)
	if !ok || port > 65535 || port == restorePort {
		return 0, false
	}

	return uint16(port), true
}

// The pinned daemon requires the protocol's common vocabulary even on
// VirtualMac, which lacks e.g. a cellular baseband. Dispatch is separate:
// an unhandled request always stops the session, never returns empty data.
func restoreDataTypes() dict {
	names := []string{
		"BasebandBootData", "BasebandData", "BasebandStackData",
		"BasebandUpdaterOutputData", "BootabilityBundle", "BootabilityBundleV2",
		"BuildIdentityDict", "BuildIdentityDictV2", "DataType",
		"DiagData", "EANData", "FDRMemoryCommit",
		"FDRTrustData", "FUDData", "FileData",
		"FileDataDone", "FirmwareUpdaterData", "FirmwareUpdaterDataV2",
		"GrapeFWData", "HPMFWData", "KernelCache",
		"MessageUseStreamedImageFile", "NORData", "OpalFWData",
		"OverlayRootDataCount", "PersonalizedBootObjectV3", "ProvisioningData",
		"RecoveryOSLocalPolicy", "RecoveryOSOverlayRootDataCount", "RootData",
		"RootTicket", "S3EOverride", "SourceBootObjectV3",
		"SourceBootObjectV4", "SsoServiceTicket", "StockholmPostflight",
		"SystemImageCanonicalMetadata", "SystemImageData", "SystemImageRootHash",
		"USBCFWData", "USBCOverride",
	}

	types := make(dict, len(names)+3)

	for _, name := range names {
		types[name] = false
	}

	types["PersonalizedData"] = true
	types["RecoveryOSASRImage"] = true
	types["URLAsset"] = true

	return types
}

// Success codes are plist integers; an absent Status is never success.
func zeroStatus(value any) bool {
	return value == uint64(0) || value == int64(0)
}

func statusField(value any) string {
	switch status := value.(type) {
	case nil:
		return "absent"
	case int64, uint64, bool:
		return fmt.Sprint(status)
	default:
		return "invalid"
	}
}
