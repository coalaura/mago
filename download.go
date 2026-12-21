package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	recoveryHash  = "edddd0d5869caaa12e29e6996a04f11590280580976a119dbd42c24fa62fe18e"
	packageHash   = "0a41b45d312ba13ea9bc0face1d31af8161f55f86d78f189fbc1ff81c34df213"
	installerName = "InstallAssistant-25G429.pkg"
	packageURL    = "https://swcdn.apple.com/content/downloads/41/14/142-74223-A_H5G5MXYK6W/pda2h5x998ukm40i2pciefgiko6caf3llw/InstallAssistant.pkg"
	recoveryURL   = "http://osrecovery.apple.com/"
)

type pin struct {
	URL, Digest string
}

type cancelReader struct {
	ctx    context.Context
	stream io.Reader
}

type downloadProgress struct {
	watchdog      *time.Timer
	label         string
	size, written int64
	last          time.Time
}

func (reader *cancelReader) Read(buffer []byte) (int, error) {
	if reader.ctx.Err() != nil {
		return 0, reader.ctx.Err()
	}

	return reader.stream.Read(buffer)
}

func (transfer *downloadProgress) Write(data []byte) (int, error) {
	if transfer.watchdog != nil {
		transfer.watchdog.Reset(90 * time.Second)
	}

	transfer.written += int64(len(data))

	gap := reportInterval()

	if progress.live {
		gap = 250 * time.Millisecond
	}

	if time.Since(transfer.last) >= gap {
		label := fmt.Sprintf("%s  %.1f MiB", transfer.label, float64(transfer.written)/(1<<20))

		if transfer.size > 0 {
			label += fmt.Sprintf("  %.1f%%", 100*float64(transfer.written)/float64(transfer.size))
		}

		updateProgress(label)

		transfer.last = time.Now()
	}

	return len(data), nil
}

func (vm *machine) media(ctx context.Context, installer bool) error {
	if installer {
		log.Stepln("Preparing macOS Tahoe 26.7.4")

		err := fetch(ctx, filepath.Join(vm.cache, installerName), pin{packageURL, packageHash}, "", 32*gib)
		if err != nil {
			return err
		}
	}

	path := filepath.Join(vm.cache, "BaseSystem.dmg")
	if exists(path) {
		return verifyFile(ctx, path, recoveryHash)
	}

	log.Subln("Requesting Apple Recovery")

	lookup, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	done := heartbeat("Requesting Apple Recovery")
	source, cookie, err := recoveryAsset(lookup)
	done()

	if err != nil {
		return err
	}

	return fetch(ctx, path, pin{source, recoveryHash}, cookie, 4*gib)
}

func verifyFile(ctx context.Context, path, expected string) error {
	stat, err := os.Lstat(path)
	if err != nil {
		return err
	}

	if !stat.Mode().IsRegular() {
		return fmt.Errorf("expected a regular file: %s", path)
	}

	handle, err := os.Open(path)
	if err != nil {
		return err
	}

	defer handle.Close()

	hash := sha256.New()

	var writer io.Writer = hash

	if stat.Size() > 256<<20 {
		defer progress.clear()

		log.Subln("Verifying " + strings.TrimSuffix(filepath.Base(path), ".part"))

		writer = io.MultiWriter(hash, &downloadProgress{label: "Verifying", size: stat.Size(), last: time.Now()})
	}

	_, err = io.Copy(writer, &cancelReader{ctx, handle})
	if err != nil {
		return err
	}

	if fmt.Sprintf("%x", hash.Sum(nil)) != expected {
		return fmt.Errorf("%s differs from the pinned SHA-256, restore the verified file or remove the cache entry", path)
	}

	return nil
}

func fetch(ctx context.Context, path string, source pin, cookie string, maxBytes int64) error {
	err := os.MkdirAll(filepath.Dir(path), 0700)
	if err != nil {
		return err
	}

	if exists(path) {
		return verifyFile(ctx, path, source.Digest)
	}

	guard, err := lock(path + ".lock")
	if err != nil {
		return fmt.Errorf("download busy for %s: %w", path, err)
	}

	defer guard.Close()

	if exists(path) {
		return verifyFile(ctx, path, source.Digest)
	}

	partial := path + ".part"

	var start int64

	if exists(partial) {
		stat, err := os.Lstat(partial)
		if err != nil || !stat.Mode().IsRegular() || stat.Size() >= maxBytes {
			return errors.New("invalid partial download")
		}

		start = stat.Size()
	}

	log.Subln("Downloading " + filepath.Base(path))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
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

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	client := http.Client{Transport: transport, Timeout: 4 * time.Hour, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		if len(via) > 8 || next.URL.Scheme != "https" || cookie != "" && !appleURL(next.URL) {
			return errors.New("unexpected download redirect")
		}

		return nil
	}}

	done := heartbeat("Connecting to Apple")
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
			err = verifyFile(ctx, partial, source.Digest)
			if err == nil {
				return os.Rename(partial, path)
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

	transfer := &downloadProgress{label: filepath.Base(path), written: start, last: time.Now()}

	if response.ContentLength > 0 {
		transfer.size = start + response.ContentLength
	}

	watchdog := time.AfterFunc(90*time.Second, cancel)
	transfer.watchdog = watchdog

	count, err := io.Copy(io.MultiWriter(file, transfer), io.LimitReader(response.Body, maxBytes-start+1))

	progress.clear()
	watchdog.Stop()

	err = errors.Join(err, file.Close())
	if err != nil {
		return err
	}

	if start+count > maxBytes {
		return errors.New("oversized download")
	}

	err = verifyFile(ctx, partial, source.Digest)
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

// The Recovery service supplies temporary URLs. Only the exact pinned
// BaseSystem digest is accepted, regardless of the negotiated URL.
func recoveryAsset(ctx context.Context) (string, string, error) {
	client := http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, "GET", recoveryURL, nil)
	if err != nil {
		return "", "", err
	}

	req.Header.Set("User-Agent", "InternetRecovery/1.0")

	response, err := client.Do(req)
	if err != nil {
		return "", "", err
	}

	response.Body.Close()

	var session *http.Cookie

	for _, cookie := range response.Cookies() {
		if cookie.Name == "session" {
			session = cookie
		}
	}

	if session == nil {
		return "", "", errors.New("no session issued by Apple Recovery")
	}

	fields := []string{"cid=" + strings.ToUpper(randomHex(8)), "sn=00000000000000000", "bid=Mac-CFF7D910A743CAAF", "k=" + strings.ToUpper(randomHex(32)), "fg=" + strings.ToUpper(randomHex(32)), "os=latest"}

	req, err = http.NewRequestWithContext(ctx, "POST", recoveryURL+"InstallationPayload/RecoveryImage", strings.NewReader(strings.Join(fields, "\n")))
	if err != nil {
		return "", "", err
	}

	req.Header.Set("User-Agent", "InternetRecovery/1.0")
	req.Header.Set("Content-Type", "text/plain")

	req.AddCookie(session)

	response, err = client.Do(req)
	if err != nil {
		return "", "", err
	}

	defer response.Body.Close()

	data, err := io.ReadAll(io.LimitReader(response.Body, 65536))
	if err != nil {
		return "", "", err
	}

	info := map[string]string{}

	for line := range strings.SplitSeq(string(data), "\n") {
		key, value, _ := strings.Cut(line, ": ")
		info[key] = strings.TrimSpace(value)
	}

	link, err := url.Parse(info["AU"])
	if err != nil || !appleURL(link) || info["AT"] == "" {
		return "", "", errors.New("unexpected Apple Recovery metadata")
	}

	return link.String(), "AssetToken=" + info["AT"], nil
}
