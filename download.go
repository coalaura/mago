package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/transfer"
	"github.com/coalaura/mago/internal/ui"
)

const (
	recoveryHash = "edddd0d5869caaa12e29e6996a04f11590280580976a119dbd42c24fa62fe18e"
	packageHash  = "0a41b45d312ba13ea9bc0face1d31af8161f55f86d78f189fbc1ff81c34df213"

	packageURL  = "https://swcdn.apple.com/content/downloads/41/14/142-74223-A_H5G5MXYK6W/pda2h5x998ukm40i2pciefgiko6caf3llw/InstallAssistant.pkg"
	recoveryURL = "http://osrecovery.apple.com/"
)

type pin struct {
	URL, Digest string
}

func fetch(ctx context.Context, path string, source pin, cookie string, maxBytes int64) error {
	return fetchChecked(ctx, path, source.URL, cookie, maxBytes, func(name string) error {
		return transfer.VerifyFile(ctx, name, source.Digest)
	})
}

func fetchChecked(ctx context.Context, path, address, cookie string, maxBytes int64, verify func(string) error) error {
	err := os.MkdirAll(filepath.Dir(path), 0700)
	if err != nil {
		return err
	}

	if host.Exists(path) {
		return verify(path)
	}

	guard, err := host.Lock(path + ".lock")
	if err != nil {
		return fmt.Errorf("download busy for %s: %w", path, err)
	}

	defer guard.Close()

	if host.Exists(path) {
		return verify(path)
	}

	partial := path + ".part"

	var start int64

	if host.Exists(partial) {
		stat, err := os.Lstat(partial)
		if err != nil || !stat.Mode().IsRegular() || stat.Size() >= maxBytes {
			return errors.New("invalid partial download")
		}

		start = stat.Size()
	}

	ui.Log.Subln("Downloading " + filepath.Base(path))

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}

	if start > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", start))
	}

	if cookie != "" {
		req.Header.Set("Cookie", cookie)
		req.Header.Set("User-Agent", "InternetRecovery/1.0")
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = time.Minute

	defer transport.CloseIdleConnections()

	client := http.Client{
		Transport: transport,
		Timeout:   4 * time.Hour,
		CheckRedirect: func(next *http.Request, via []*http.Request) error {
			if len(via) > 8 || next.URL.Scheme != "https" || !appleURL(next.URL) {
				return errors.New("unexpected download redirect")
			}

			return nil
		},
	}

	done := ui.Heartbeat("Connecting to Apple")
	response, err := client.Do(req)
	done()

	if err != nil {
		return fmt.Errorf("download %s: %w", filepath.Base(path), err)
	}

	defer response.Body.Close()

	if response.StatusCode == 200 {
		start = 0
	} else if response.StatusCode != 206 || !strings.HasPrefix(response.Header.Get("Content-Range"), fmt.Sprintf("bytes %d-", start)) {
		if response.StatusCode == 416 && start > 0 {
			err = verify(partial)
			if err == nil {
				return os.Rename(partial, path)
			}

			if ctx.Err() != nil {
				return ctx.Err()
			}

			os.Remove(partial)
		}

		return fmt.Errorf("download %s: HTTP %s", filepath.Base(path), response.Status)
	}

	flags := os.O_CREATE | os.O_WRONLY

	if start == 0 {
		flags |= os.O_TRUNC
	} else {
		flags |= os.O_APPEND
	}

	file, err := os.OpenFile(partial, flags, 0600)
	if err != nil {
		return err
	}

	transfer := &ui.Transfer{Label: filepath.Base(path), Written: start, Last: time.Now()}

	if response.ContentLength > 0 {
		transfer.Size = start + response.ContentLength
	}

	watchdog := time.AfterFunc(90*time.Second, cancel)
	transfer.Watchdog = watchdog

	count, err := io.Copy(io.MultiWriter(file, transfer), io.LimitReader(response.Body, maxBytes-start+1))

	ui.Progress.Clear()
	watchdog.Stop()

	err = errors.Join(err, file.Close())
	if err != nil {
		return err
	}

	if start+count > maxBytes {
		return errors.New("oversized download")
	}

	err = verify(partial)
	if err != nil {
		if ctx.Err() == nil {
			os.Remove(partial)
		}

		return err
	}

	return os.Rename(partial, path)
}

func appleURL(address *url.URL) bool {
	return (address.Scheme == "http" || address.Scheme == "https") && strings.HasSuffix(address.Hostname(), ".apple.com") && address.User == nil && address.Port() == ""
}

// Recovery URLs and session tokens are short lived. Do not persist them.
func recoveryAsset(ctx context.Context) (map[string]string, error) {
	client := http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, "GET", recoveryURL, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("User-Agent", "InternetRecovery/1.0")

	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}

	response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("start Apple Recovery session: HTTP %s", response.Status)
	}

	var session *http.Cookie

	for _, cookie := range response.Cookies() {
		if cookie.Name == "session" {
			session = cookie
		}
	}

	if session == nil {
		return nil, errors.New("no session issued by Apple Recovery")
	}

	fields := []string{"cid=" + strings.ToUpper(host.RandomHex(8)), "sn=00000000000000000", "bid=Mac-CFF7D910A743CAAF", "k=" + strings.ToUpper(host.RandomHex(32)), "fg=" + strings.ToUpper(host.RandomHex(32)), "os=latest"}

	req, err = http.NewRequestWithContext(ctx, "POST", recoveryURL+"InstallationPayload/RecoveryImage", strings.NewReader(strings.Join(fields, "\n")))
	if err != nil {
		return nil, err
	}

	req.Header.Set("User-Agent", "InternetRecovery/1.0")
	req.Header.Set("Content-Type", "text/plain")

	req.AddCookie(session)

	response, err = client.Do(req)
	if err != nil {
		return nil, err
	}

	defer response.Body.Close()

	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("look up Apple Recovery image: HTTP %s", response.Status)
	}

	data, err := io.ReadAll(io.LimitReader(response.Body, 65536))
	if err != nil {
		return nil, err
	}

	info := map[string]string{}

	for line := range strings.SplitSeq(string(data), "\n") {
		key, value, _ := strings.Cut(line, ": ")
		info[key] = strings.TrimSpace(value)
	}

	kinds := []string{"A", "C"}

	for _, kind := range kinds {
		link, err := url.Parse(info[kind+"U"])
		if err != nil || !appleURL(link) || info[kind+"T"] == "" {
			return nil, errors.New("unexpected Apple Recovery metadata")
		}
	}

	return info, nil
}
