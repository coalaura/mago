package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"howett.net/plist"

	"github.com/coalaura/mago/internal/host"
)

type catalogRelease struct {
	version, build, channel, board, series string
}

// Scheduled metadata check. It never downloads the installer or starts a VM.
func TestLiveTahoeCatalog(t *testing.T) {
	if os.Getenv("MAGO_CHECK_CATALOG") != "1" {
		t.Skip("live catalog check is opt-in")
	}

	selected, err := discover(t.Context(), "", metadata)
	if err != nil {
		t.Fatal(err)
	}

	t.Logf("Selected macOS %s (%s), %d bytes", selected.Version, selected.Build, selected.Size)

	if selected != bundledInstaller {
		t.Errorf("Apple's compatible installer changed to %s (%s). Smoke-test creation and refresh the offline pin.", selected.Version, selected.Build)
	}
}

func TestInstallerChunks(t *testing.T) {
	data := []byte("two chunks")
	raw := testChunkMap(data[:3], data[3:])

	chunks, err := chunkMap(raw, int64(len(data)), false)
	if err != nil {
		t.Fatal(err)
	}

	_, err = chunkMap(raw, 0, true)
	if err == nil {
		t.Fatal("unsigned Recovery accepted")
	}

	signed := append(bytes.Clone(raw[:len(raw)-32]), make([]byte, 256)...)
	signed[10] = 1

	_, err = chunkMap(signed, 0, true)
	if err == nil {
		t.Fatal("bad Recovery signature accepted")
	}

	_, err = chunkMap(raw, 2, false)
	if err == nil {
		t.Fatal("wrong total size accepted")
	}

	offsets := []int{0, 4, 8, 9, 10, 12, 20, 28, 36, 51, len(raw) - 1}

	for _, offset := range offsets {
		broken := bytes.Clone(raw)
		broken[offset] ^= 1

		_, err = chunkMap(broken, int64(len(data)), false)
		if err == nil {
			t.Errorf("accepted corruption at %d", offset)
		}
	}

	path := filepath.Join(t.TempDir(), "fake.pkg")
	samples := [][]byte{data, []byte("Two chunks"), data[:9], append(bytes.Clone(data), 0)}

	for _, sample := range samples {
		err = os.WriteFile(path, sample, 0600)
		if err != nil {
			t.Fatal(err)
		}

		sum, err := verifyChunks(t.Context(), path, chunks)

		if bytes.Equal(data, sample) {
			if err != nil || sum != host.Digest(data) {
				t.Errorf("got %q, %v", sum, err)
			}
		} else if err == nil {
			t.Error("accepted modified installer")
		}
	}
}

func TestReleaseCatalog(t *testing.T) {
	releases := []catalogRelease{
		{"26.7.2", "25G332", "CUSTOMER", "Mac-27AD2F918AE68F61", "25.6"},
		{"26.7.10", "25G700", "CUSTOMER", "Mac-27AD2F918AE68F61", "25.6"},
		{"26.7.11", "25G750", "SEED", "Mac-27AD2F918AE68F61", "25.6"},
		{"26.7.12", "25G755a", "CUSTOMER", "Mac-27AD2F918AE68F61", "25.6"},
		{"26.7.13", "25G760", "CUSTOMER", "another-board", "25.6"},
		{"26.7.14", "25G765", "CUSTOMER", "Mac-27AD2F918AE68F61", "25.7"},
		{"27.1", "27B500", "CUSTOMER", "Mac-27AD2F918AE68F61", "27.1"},
	}

	files := make(map[string][]byte, 2*len(releases)+1)
	products := make(map[string]any, len(releases))

	for _, row := range releases {
		dist := "https://swdist.apple.com/content/downloads/" + row.build + ".dist"
		pkg := "https://swcdn.apple.com/content/downloads/" + row.build + "/InstallAssistant.pkg"

		files[dist] = fmt.Appendf(nil, `<installer-gui-script>
   <auxinfo><dict><key>VERSION</key><string>%s</string><key>BUILD</key><string>%s</string></dict></auxinfo>
   <tags><tag>%s</tag></tags><script><![CDATA[var supportedBoardIDs = ['%s'];]]></script>
   <pkg-ref id="InstallAssistant" version="%s.%s">InstallAssistant.pkg</pkg-ref>
   </installer-gui-script>`, row.version, row.build, row.channel, row.board, row.series, row.build[3:])

		files[pkg+".integrityDataV1"] = testChunkMap([]byte("test"))

		products[row.build] = map[string]any{
			"ExtendedMetaInfo": map[string]any{"InstallAssistantPackageIdentifiers": map[string]string{"SharedSupport": "com.apple.pkg.InstallAssistant.macOSTahoe"}},
			"Distributions":    map[string]string{"English": dist},
			"Packages":         []map[string]any{{"URL": pkg, "Size": 4, "IntegrityDataURL": pkg + ".integrityDataV1"}},
		}
	}

	data, err := plist.Marshal(map[string]any{"Products": products}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}

	files[tahoeCatalog] = data

	get := func(_ context.Context, address, cookie string, _ int64) ([]byte, error) {
		data, ok := files[address]
		if !ok || cookie != "" {
			return nil, fmt.Errorf("unexpected request %s", address)
		}

		return data, nil
	}

	builds := map[string]string{"": "25G700", "26.7.2": "25G332", "26.7.11": "", "26.7.14": "", "27.1": ""}

	for version, build := range builds {
		selected, err := discover(t.Context(), version, get)
		if (err == nil) != (build != "") || selected.Build != build {
			t.Errorf("requested %q: %+v, %v", version, selected, err)
		}
	}

	delete(files, "https://swdist.apple.com/content/downloads/25G700.dist")

	_, err = discover(t.Context(), "", get)
	if err == nil {
		t.Error("silently selected older installer on metadata failure")
	}

	invalidHosts := []string{"http://swcdn.apple.com", "https://swcdn.apple.com.bad", "https://x@swcdn.apple.com", "https://localhost"}

	for _, bad := range invalidHosts {
		if packageAddress(bad + "/content/downloads/foo/InstallAssistant.pkg") {
			t.Error("accepted " + bad)
		}
	}
}

func TestVersionSelection(t *testing.T) {
	versions := []string{"26.7", "26.7.4", "26.7.5", "26.5", "26.7.5b", "26.7.01", "27.0", "latest", "../escape"}

	for _, value := range versions {
		var opts options

		args := []string{"mago", "create", "vm", "--accept-license", "--macos", value}

		err := cliRun(args, func(_ context.Context, parsed options) error {
			opts = parsed

			return nil
		})

		good := value == "26.7" || value == "26.7.4" || value == "26.7.5"

		if good != (err == nil) || good && opts.macos != value {
			t.Errorf("version %s: %v", value, err)
		}
	}

	vm := newMachine(options{dir: t.TempDir(), action: "create", license: true, macos: bundledInstaller.Version})

	err := host.SecureDir(vm.private)
	if err != nil {
		t.Fatal(err)
	}

	selected, err := vm.selectInstaller(t.Context())
	if err != nil || selected != bundledInstaller {
		t.Fatal("wrong explicit installer")
	}

	err = vm.initialize(selected)
	if err != nil {
		t.Fatal(err)
	}

	vm.macos = ""

	err = vm.load()
	if err != nil || vm.state.Installer != selected || vm.spec.Build != selected.Build || vm.spec.MacOS != selected.Version {
		t.Fatalf("resume: %v", err)
	}

	vm.macos = legacyInstaller.Version

	err = vm.load()
	if err == nil {
		t.Fatal("changed version on resume")
	}

	vm.macos = ""
	vm.state.Installer.URL = strings.Replace(selected.URL, "apple.com", "example.org", 1)

	err = host.SaveJSON(vm.statePath, vm.state)
	if err != nil {
		t.Fatal(err)
	}

	err = vm.load()
	if err == nil {
		t.Fatal("tampered installer accepted")
	}

	vm.state.Installer = installer{}
	vm.spec.Build = ""
	vm.spec.MacOS = ""

	err = host.SaveJSON(vm.statePath, vm.state)
	if err != nil {
		t.Fatal(err)
	}

	err = host.SaveJSON(vm.configPath, vm.spec)
	if err != nil {
		t.Fatal(err)
	}

	err = vm.load()
	if err != nil || vm.state.Installer != legacyInstaller {
		t.Fatalf("old installation: %v", err)
	}

	err = host.SaveJSON(vm.statePath, vm.state)
	if err != nil {
		t.Fatal(err)
	}

	err = vm.load()
	if err != nil {
		t.Fatalf("resumed old installation: %v", err)
	}
}

func TestResumeMedia(t *testing.T) {
	vm := &machine{cache: t.TempDir()}
	vm.state.Installer = bundledInstaller

	path := filepath.Join(vm.cache, "BaseSystem-"+bundledInstaller.Build+".dmg")
	writeFixture(t, path, []byte("damaged"))
	writeFixture(t, path+".chunklist", testChunkMap([]byte("damaged")))

	phases := []string{"install", "configure", "verify", "confirm"}

	for _, phase := range phases {
		vm.recoveryPath = ""
		vm.state.Phase = phase
		err := vm.prepareMedia(t.Context())

		if phase == "install" || phase == "configure" {
			if err == nil || !strings.Contains(err.Error(), "signed Apple Recovery") || vm.recoveryPath != path {
				t.Fatalf("%s failed to check Recovery: %q, %v", phase, vm.recoveryPath, err)
			}
		} else if err != nil || vm.recoveryPath != "" {
			t.Fatalf("%s unexpectedly required media: %v", phase, err)
		}
	}
}

func TestChunkResume(t *testing.T) {
	body := []byte("verified package")

	chunks, err := chunkMap(testChunkMap(body[:4], body[4:]), int64(len(body)), false)
	if err != nil {
		t.Fatal(err)
	}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "bytes=6-" {
			t.Error("did not resume partial file")
		}

		w.Header().Set("Content-Range", "bytes 6-15/16")
		w.WriteHeader(http.StatusPartialContent)
		w.Write(body[6:])
	}))

	defer server.Close()

	prefixes := []string{"Verifi", "verifi"}

	for _, prefix := range prefixes {
		target := filepath.Join(t.TempDir(), "installer.pkg")
		writeFixture(t, target+".part", []byte(prefix))

		err := fetchChecked(t.Context(), target, server.URL, "", 32*gib, func(path string) error {
			_, err := verifyChunks(t.Context(), path, chunks)
			return err
		})

		if prefix == "verifi" {
			got, readErr := os.ReadFile(target)
			if err != nil || readErr != nil || !bytes.Equal(got, body) {
				t.Fatalf("resume: %v, %v, %q", err, readErr, got)
			}
		} else if err == nil || host.Exists(target) || host.Exists(target+".part") {
			t.Fatal("accepted or retained corrupt partial file")
		}
	}
}

func TestInstalledVersion(t *testing.T) {
	vm := &machine{spec: config{CPUs: 6, Memory: 12}}
	vm.state.Installer = bundledInstaller

	want := bundledInstaller.Version + " " + bundledInstaller.Build + " 25.6.0"

	reports := []string{
		want,
		"26.7.4 " + bundledInstaller.Build + " 25.6.0",
		bundledInstaller.Version + " 25G429 25.6.0",
		bundledInstaller.Version + " " + bundledInstaller.Build + " 25.7.0",
	}

	for _, report := range reports {
		err := vm.verifyConfiguration(report + " 6 6 12884901888 1")
		if (err == nil) != (report == want) {
			t.Errorf("%s: %v", report, err)
		}
	}
}

func testChunkMap(data ...[]byte) []byte {
	end := 36 + 36*len(data)
	raw := make([]byte, 36, end+sha256.Size)
	copy(raw, "CNKL")
	little.PutUint32(raw[4:], 36)
	raw[8] = 1
	raw[9] = 1
	raw[10] = 2
	little.PutUint64(raw[12:], uint64(len(data)))
	little.PutUint64(raw[20:], 36)
	little.PutUint64(raw[28:], uint64(end))

	for _, part := range data {
		raw = little.AppendUint32(raw, uint32(len(part)))
		sum := sha256.Sum256(part)
		raw = append(raw, sum[:]...)
	}

	sum := sha256.Sum256(raw)
	return append(raw, sum[:]...)
}
