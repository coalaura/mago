package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

const (
	restoreAssetBase  = "https://wkms-public.apple.com/fcs-keys/"
	restoreAssetChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_="
	restoreAssetLimit = 1 << 20
)

// The default reply goes on the restored control channel. A nonzero
// DataPort requests a one-shot, length-prefixed binary plist over USBMux.
// It is a guest service, never a host TCP destination.
func (session *restoreSession) serveAsset(message, args dict) (dict, error) {
	port, ok := restoreDataPort(message)
	if !ok {
		return nil, errors.New("invalid URLAsset port")
	}

	if port != 0 && (session.asset != nil || (session.asr != nil && port == session.asr.remote)) {
		return nil, errors.New("conflicting URLAsset transfer")
	}

	if port == 0 && session.fileData != nil {
		return nil, errors.New("URLAsset during boot object transfer")
	}

	session.assetRequests++
	debug("VMApple | URLAsset request %d (DataPort=%d)", session.assetRequests, port)

	reply, err := restoreAsset(session.ctx, session.downloadClient(), args)
	if err != nil {
		return nil, err
	}

	if port == 0 {
		session.assetReplies++

		return reply, nil
	}

	mux := &restoreMux{assetPort: port}

	err = mux.enqueue(reply)
	if err != nil {
		return nil, err
	}

	session.asset = mux
	session.assetReplies++

	return nil, nil
}

// RestoreOS can request a public Apple asset for the encrypted image.
// Restrict this to the 26C91 WKMS service and an opaque asset ID. Do not
// forward guest headers, credentials, query strings, or follow redirects.
func restoreAsset(ctx context.Context, client *http.Client, args dict) (dict, error) {
	target, _ := args["RequestURL"].(string)

	key, ok := strings.CutPrefix(target, restoreAssetBase)
	if args["RequestMethod"] != http.MethodGet || !ok || len(key) < 16 || len(key) > 128 || strings.Trim(key, restoreAssetChars) != "" {
		return nil, errors.New("unsupported restore asset destination or method")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, errors.New("invalid Apple asset request")
	}

	req.Header.Set("Accept-Encoding", "identity")

	resp, err := client.Do(req)
	if err != nil {
		// net/http errors can contain the complete asset URL.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		return nil, errors.New("failed to contact Apple for restore asset")
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching Apple restore asset: HTTP %d", resp.StatusCode)
	}

	if resp.ContentLength > restoreAssetLimit {
		return nil, errors.New("oversized Apple restore asset")
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, restoreAssetLimit+1))
	if err != nil || len(body) == 0 || len(body) > restoreAssetLimit || (resp.ContentLength >= 0 && resp.ContentLength != int64(len(body))) {
		return nil, errors.New("invalid Apple restore asset")
	}

	debug("VMApple | Apple URLAsset HTTP %d (%d bytes)", resp.StatusCode, len(body))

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
