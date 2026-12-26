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

// A worker only fetches the HTTP response. The USBMux loop remains
// the sole owner of session state, plist framing and sequence numbers.
type assetFetch struct {
	cancel context.CancelFunc
	done   chan struct{}
	reply  dict
	err    error
}

// A nonzero DataPort is a one-shot guest service, never a host TCP
// destination. Without one, the reply must stay in control channel order.
func (session *restoreSession) serveAsset(port uint16, args dict, async bool) (dict, error) {
	if port == 0 && session.fileData != nil {
		return nil, errors.New("URLAsset during boot object transfer")
	}

	target, err := assetURL(args)
	if err != nil {
		return nil, err
	}

	session.assetRequests++

	debug("VMApple | URLAsset request %d (DataPort=%d)", session.assetRequests, port)

	client := session.downloadClient()

	if async && port != 0 {
		fetch := startAssetFetch(session.ctx, client, target)
		session.addService(&restoreMux{assetPort: port, fetch: fetch})

		return nil, nil
	}

	reply, err := restoreAsset(session.ctx, client, target)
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

	session.addService(mux)
	session.assetReplies++

	return nil, nil
}

// The guest may wait for the reply after SYN-ACK without sending another
// packet. Wait here for this port's fetch only.
func (mux *restoreMux) finishAsset() error {
	fetch := mux.fetch
	<-fetch.done

	fetch.cancel()
	mux.fetch = nil

	if fetch.err != nil {
		return fetch.err
	}

	return mux.enqueue(fetch.reply)
}

// Start the GET before opening the guest port so downloads can overlap.
func startAssetFetch(ctx context.Context, client *http.Client, target string) *assetFetch {
	ctx, cancel := context.WithCancel(ctx)
	fetch := &assetFetch{cancel: cancel, done: make(chan struct{})}

	go func() {
		defer close(fetch.done)

		fetch.reply, fetch.err = restoreAsset(ctx, client, target)
	}()

	return fetch
}

// RestoreOS can request a public Apple asset for the encrypted image.
// Restrict this to the 26C91 WKMS service and an opaque asset ID. Do not
// forward guest headers, credentials, query strings, or follow redirects.
func assetURL(args dict) (string, error) {
	target, _ := args["RequestURL"].(string)

	key, ok := strings.CutPrefix(target, restoreAssetBase)
	if args["RequestMethod"] != http.MethodGet || !ok || len(key) < 16 || len(key) > 128 || strings.Trim(key, restoreAssetChars) != "" {
		return "", errors.New("unsupported restore asset destination or method")
	}

	return target, nil
}

func restoreAsset(ctx context.Context, client *http.Client, target string) (dict, error) {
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
