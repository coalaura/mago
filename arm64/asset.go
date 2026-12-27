package arm64

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/coalaura/mago/internal/ui"
)

const (
	restoreAssetHost      = "wkms-public.apple.com"
	restoreAssetCDN       = "fcs-keys-pub-prod.cdn-apple.com"
	restoreAssetBase      = "https://" + restoreAssetHost + "/fcs-keys/"
	restoreAssetRedirects = 3
	restoreAssetChars     = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_="
	restoreAssetLimit     = 1 << 20
)

// A worker only fetches the HTTP response. The USBMux loop remains
// the sole owner of session state, plist framing and sequence numbers.
type assetFetch struct {
	cancel context.CancelFunc
	done   chan struct{}
	reply  dict
	err    error
}

// Keep redirect failures independent of the URL and signed query.
type assetRedirectError struct {
	hop    int
	status int
	cause  error
}

func (failure *assetRedirectError) Error() string {
	return fmt.Sprintf("Apple URLAsset redirect %d (HTTP %d): %v", failure.hop, failure.status, failure.cause)
}

func (failure *assetRedirectError) Unwrap() error {
	return failure.cause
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

	ui.Debug("VMApple | URLAsset request %d (DataPort=%d)", session.assetRequests, port)

	client := session.downloadClient()

	if async && port != 0 {
		fetch := startAssetFetch(session.ctx, client, target)
		session.addService(&restoreMux{replyPort: port, fetch: fetch})

		return nil, nil
	}

	reply, err := restoreAsset(session.ctx, client, target)
	if err != nil {
		return nil, err
	}

	if port == 0 {
		return reply, nil
	}

	mux := &restoreMux{replyPort: port}

	err = mux.queueReply(reply, session)
	if err != nil {
		return nil, err
	}

	session.addService(mux)

	return nil, nil
}

// The guest may wait for the reply after SYN-ACK without sending another
// packet. Wait here for this port's fetch only.
func (mux *restoreMux) finishAsset(session *restoreSession) error {
	fetch := mux.fetch
	<-fetch.done

	fetch.cancel()
	mux.fetch = nil

	if fetch.err != nil {
		return fetch.err
	}

	return mux.queueReply(fetch.reply, session)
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

// The guest can only request a WKMS asset by ID. Only a redirect from
// Apple can supply a CDN address or signed query string.
func assetURL(args dict) (string, error) {
	target, _ := args["RequestURL"].(string)

	key, ok := strings.CutPrefix(target, restoreAssetBase)
	if args["RequestMethod"] != http.MethodGet || !ok || len(key) < 16 || len(key) > 128 || strings.Trim(key, restoreAssetChars) != "" {
		return "", errors.New("unsupported restore asset destination or method")
	}

	return target, nil
}

func checkAssetRedirect(next *http.Request, via []*http.Request) error {
	reject := func(reason string) error {
		return &assetRedirectError{
			hop:    len(via),
			status: next.Response.StatusCode,
			cause:  errors.New(reason),
		}
	}

	if len(via) > restoreAssetRedirects {
		return reject("redirect limit exceeded")
	}

	target := next.URL
	if next.Method != http.MethodGet || target.Scheme != "https" || target.User != nil || target.Opaque != "" || target.Fragment != "" {
		return reject("invalid redirect URL")
	}

	host := strings.ToLower(strings.TrimSuffix(target.Host, ":443"))
	if host != restoreAssetHost && host != restoreAssetCDN {
		return reject("unapproved redirect host or port")
	}

	if target.EscapedPath() != via[0].URL.EscapedPath() {
		return reject("redirect changed the asset path")
	}

	for _, previous := range via {
		if strings.EqualFold(previous.URL.Hostname(), host) && previous.URL.RawQuery == target.RawQuery {
			return reject("redirect loop")
		}
	}

	// Send exactly the approved host, including on a case-insensitive match.
	target.Host = host

	// net/http adds Referer before CheckRedirect, including the previous query.
	next.Header.Del("Referer")

	ui.Debug("VMApple | Apple URLAsset redirect %d (HTTP %d, %s -> %s)", len(via), next.Response.StatusCode, via[len(via)-1].URL.Hostname(), host)

	return nil
}

func restoreAsset(ctx context.Context, client *http.Client, target string) (dict, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, errors.New("invalid Apple asset request")
	}

	req.Header.Set("Accept-Encoding", "identity")

	// Share the transport and one timeout across the chain without
	// changing the redirect policy of concurrent IPSW range requests.
	assets := http.Client{
		Transport:     client.Transport,
		Timeout:       client.Timeout,
		CheckRedirect: checkAssetRedirect,
	}

	resp, err := assets.Do(req)
	if err != nil {
		// Only CheckRedirect failures return both a response and an error.
		// The outer error can contain the complete URL or Location.
		if resp != nil {
			blocked, ok := errors.AsType[*assetRedirectError](err)
			if ok {
				return nil, blocked
			}
		}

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

	ui.Debug("VMApple | Apple URLAsset HTTP %d (%d bytes)", resp.StatusCode, len(body))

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
