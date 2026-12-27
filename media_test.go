package main

import (
	"archive/tar"
	"bytes"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/go-filesystems/hfsplus"
	"howett.net/plist"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/transfer"
)

type recoveryJobSpec struct {
	ProgramArguments []string
	Label            string
	RunAtLoad        bool
}

// Use real on-disk formats with a tiny synthetic app and Recovery volume.
// Neither Apple's downloads nor a privileged runner are required.
func compressed(t *testing.T, data []byte) []byte {
	t.Helper()

	var buf bytes.Buffer

	compressor := zlib.NewWriter(&buf)

	_, err := compressor.Write(data)
	if err != nil {
		t.Fatal(err)
	}

	err = compressor.Close()
	if err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

func fakeRecovery(t *testing.T) []byte {
	t.Helper()

	file := filepath.Join(t.TempDir(), "system.hfs")

	volume, err := hfsplus.Format(file, 16<<20, hfsplus.FormatConfig{Label: "Test"})
	if err != nil {
		t.Fatal(err)
	}

	directories := []string{"/System", "/System/Library", "/System/Library/CoreServices", daemonDir}

	for _, dir := range directories {
		err = volume.MkDir(dir, 0755)
		if err != nil {
			t.Fatal(err)
		}
	}

	err = volume.WriteFile("/System/Library/CoreServices/boot.efi", []byte("fixture"), 0644)
	if err != nil {
		t.Fatal(err)
	}

	writeRecoveryVersion(t, volume.(*hfsplus.Volume), "26.6.2", "25G83")

	err = volume.Close()
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}

	packed := compressed(t, data)

	blocks := make([]byte, 204+2*40)
	copy(blocks, "mish")
	big.PutUint64(blocks[16:], uint64(len(data)/512))
	big.PutUint32(blocks[200:], 2)
	big.PutUint32(blocks[204:], 0x80000005)
	big.PutUint64(blocks[220:], uint64(len(data)/512))
	big.PutUint64(blocks[236:], uint64(len(packed)))
	big.PutUint32(blocks[244:], 0xffffffff)

	catalog, err := plist.Marshal(dict{"resource-fork": dict{"blkx": []dict{{"Name": "Apple_HFS", "Data": blocks}}}}, plist.XMLFormat)
	if err != nil {
		t.Fatal(err)
	}

	footer := make([]byte, 512)
	copy(footer, "koly")
	big.PutUint64(footer[32:], uint64(len(packed)))
	big.PutUint64(footer[216:], uint64(len(packed)))
	big.PutUint64(footer[224:], uint64(len(catalog)))

	return append(append(packed, catalog...), footer...)
}

func odc(name, content string, mode int) []byte {
	return fmt.Appendf(nil, "070707%012o%06o%024o%011o%06o%011o%s\x00%s", 0, mode, 0, 0, len(name)+1, len(content), name, content)
}

func fakeInstaller(t *testing.T) []byte {
	t.Helper()

	payload := odc("./Applications/"+app+"/", "", 0040755)
	payload = append(payload, odc("./Applications/"+app+"/Contents/Info.plist", "fixture", 0100644)...)
	payload = append(payload, odc("./Applications/"+program, "installer", 0100755)...)

	// Exercise a last entry that needs 40 bytes of padding.
	payload = append(payload, odc("./Applications/"+app+"/Contents/version.plist", strings.Repeat("x", 472), 0100644)...)
	payload = append(payload, odc("TRAILER!!!", "", 0)...)

	raw := fmt.Appendf(nil, "<xar><toc><file><file><name>Payload</name><data><offset>0</offset><length>%d</length></data></file></file></toc></xar>", len(payload))
	toc := compressed(t, raw)

	header := make([]byte, 28)
	copy(header, "xar!")
	big.PutUint16(header[4:], 28)
	big.PutUint16(header[6:], 1)
	big.PutUint64(header[8:], uint64(len(toc)))
	big.PutUint64(header[16:], uint64(len(raw)))

	footer := make([]byte, 512)
	copy(footer, "koly")

	return append(append(append(header, toc...), payload...), footer...)
}

func TestPrivateMedia(t *testing.T) {
	vm := newMachine(options{dir: t.TempDir(), action: "create", license: true})
	vm.cache = t.TempDir()

	err := host.SecureDir(vm.private)
	if err != nil {
		t.Fatal(err)
	}

	err = vm.initialize(bundledInstaller)
	if err != nil {
		t.Fatal(err)
	}

	err = vm.load()
	if err != nil {
		t.Fatal(err)
	}

	recovery := fakeRecovery(t)
	input := filepath.Join(vm.cache, "BaseSystem.dmg")

	vm.recoveryPath = input
	vm.packageSHA = host.Digest(fakeInstaller(t))

	writeFixture(t, input, recovery)
	writeFixture(t, filepath.Join(vm.cache, bundledInstaller.filename()), fakeInstaller(t))

	phases := []string{"recovery", "restage", "configure"}

	stagingMarkers := []string{
		`diskutil eraseVolume HFS+ MAGOSTAGE "$found"`,
		`tar -xpf "$v/APP.TAR" -C "$stage"`,
		`cat "$package"/PKG[0-9][0-9].BIN >"$ss"`,
	}

	for _, phase := range phases {
		vm.work = t.TempDir()
		vm.state.Phase = phase

		store := ""

		if phase != "recovery" {
			store = host.UUID()
			vm.state.Volume = host.UUID()
		}

		if phase == "restage" {
			vm.state.Phase = "recovery"
		}

		job, err := vm.recoveryTools(context.Background(), store)
		if err != nil {
			t.Fatalf("%s: %v", phase, err)
		}

		if job.offset < partitionStart || len(job.nonce) != 32 {
			t.Fatal("missing receipt")
		}

		file, err := os.Open(filepath.Join(vm.work, "recovery.img"))
		if err != nil {
			t.Fatal(err)
		}

		size := int64(16 << 20)

		volume, err := hfsplus.Open(io.NewSectionReader(file, partitionStart, size), size)
		if err != nil {
			t.Fatal(err)
		}

		daemon, err := volume.ReadFile(daemonPath)
		if err != nil {
			t.Fatal(err)
		}

		var jobSpec recoveryJobSpec

		_, err = plist.Unmarshal(daemon, &jobSpec)
		if err != nil || !jobSpec.RunAtLoad || jobSpec.Label != "local.mago.recovery" || !slices.Equal(jobSpec.ProgramArguments, []string{"/bin/sh", "/mago-recovery.sh"}) {
			t.Fatalf("unexpected Recovery job: %+v %v", jobSpec, err)
		}

		data, err := volume.ReadFile(scriptPath)
		if err != nil {
			t.Fatal(err)
		}

		volume.Close()
		file.Close()

		if !bytes.HasPrefix(data, []byte("#!/bin/sh\n")) || !bytes.Contains(data, []byte("\nannounce LAUNCHD\n")) || bytes.Contains(data, []byte("&#xA;")) {
			t.Fatal("missing literal Recovery script line breaks")
		}

		if runtime.GOOS == "linux" {
			// Validate the final assembled script without running guest operations.
			check := exec.Command("/bin/sh", "-n")
			check.Stdin = bytes.NewReader(data)

			out, err := check.CombinedOutput()
			if err != nil {
				t.Fatalf("%s script syntax: %v: %s", phase, err, out)
			}
		}

		placeholders := regexp.MustCompile("@[A-Z]+@")
		if placeholders.Match(data) || !bytes.Contains(data, []byte(job.nonce)) {
			t.Fatalf("unrendered job %s: %q", phase, placeholders.Find(data))
		}

		if phase == "configure" && !bytes.Contains(data, []byte(bundledInstaller.Build)) {
			t.Fatal("account setup did not require the selected build")
		}

		if phase != "configure" && !bytes.Contains(data, []byte(vm.packageSHA)) {
			t.Fatal("staging did not check the verified installer digest")
		}

		for _, marker := range stagingMarkers {
			if bytes.Contains(data, []byte(marker)) != (phase != "configure") {
				t.Fatalf("%s: wrong installer staging for %q", phase, marker)
			}
		}

		if bytes.Contains(data, []byte(`$vol/.mago-`)) {
			t.Fatal("staging installer on the target disk")
		}

		if phase == "recovery" && bytes.Index(data, []byte("state SIZE")) > bytes.Index(data, []byte("state FORMATTING")) {
			t.Fatal("target format precedes staging checks")
		}

		if bytes.Contains(data, []byte("diskutil eraseDisk")) != (phase == "recovery") {
			t.Fatal("unsafe format request")
		}

		if bytes.Contains(data, []byte("startosinstall")) == (phase == "configure") {
			t.Fatal("wrong task")
		}
	}

	err = transfer.VerifyFile(t.Context(), input, host.Digest(recovery))
	if err != nil {
		t.Fatal(err)
	}
}

func TestAppArchive(t *testing.T) {
	fixture := fakeInstaller(t)
	name := filepath.Join(t.TempDir(), "fixture.pkg")

	writeFixture(t, name, fixture)

	file, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}

	defer file.Close()

	payload, err := installerPayload(file, int64(len(fixture)))
	if err != nil {
		t.Fatal(err)
	}

	data, err := appArchive(payload)
	if err != nil {
		t.Fatal(err)
	}

	if len(data)%512 != 0 || !bytes.HasSuffix(data, make([]byte, 1024+40)) {
		t.Fatalf("incomplete APP.TAR padding or footer (%d bytes)", len(data))
	}

	reader := tar.NewReader(bytes.NewReader(data))

	var (
		executable bool
		version    bool
	)

	for {
		entry, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			t.Fatal(err)
		}

		body, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}

		switch entry.Name {
		case program:
			executable = entry.Mode == 0755 && string(body) == "installer"
		case app + "/Contents/version.plist":
			version = string(body) == strings.Repeat("x", 472)
		}
	}

	if !executable || !version {
		t.Fatal("incomplete installer app")
	}

	bad := append(odc("foo/../outside", "bad", 0100644), payload...)

	_, err = appArchive(bad)
	if err == nil {
		t.Fatal("traversal accepted")
	}

	raw := []byte("070707")

	_, err = readCPIO(raw)
	if err == nil {
		t.Fatal("truncation accepted")
	}
}

func TestCPIOBounds(t *testing.T) {
	// Old ASCII allows a 33-bit timestamp and a name size including the NUL.
	name := strings.Repeat("x", 4095)
	entry := odc(name, "ok", 0100644)
	copy(entry[48:59], "77777777777")
	trailer := odc("TRAILER!!!", "", 0)

	entries, err := readCPIO(append(entry, trailer...))
	if err != nil {
		t.Fatalf("valid old ASCII entry rejected: %v", err)
	}

	if len(entries) != 1 {
		t.Fatalf("expected one entry, got %d", len(entries))
	}

	member := entries[0]
	if member.name != name || member.mtime != 1<<33-1 || string(member.content) != "ok" {
		t.Fatalf("old ASCII entry truncated: name length %d, mtime %d, content %q", len(member.name), member.mtime, member.content)
	}

	oversized := odc("x", "", 0100644)
	copy(oversized[65:76], "77777777777")

	unterminated := odc("x", "", 0100644)
	unterminated[len(unterminated)-1] = 'y'

	// A new ASCII header must have room for the name and alignment padding.
	header := []byte("070701" + strings.Repeat("0", 104))
	copy(header[94:102], "00000003")

	unpadded := append(header, 'a', 'b', 0)

	tooLarge := append(bytes.Clone(unpadded), 0, 0, 0)
	copy(tooLarge[54:62], "ffffffff")

	invalidNames := map[string][]byte{
		"empty name":         odc("", "", 0),
		"long name":          odc(name+"x", "", 0),
		"missing terminator": unterminated,
	}

	for label, data := range invalidNames {
		_, err := readCPIO(append(data, trailer...))
		if err == nil {
			t.Errorf("%s accepted", label)
		}
	}

	truncated := map[string][]byte{
		"short name":       entry[:77],
		"short file":       entry[:len(entry)-1],
		"33-bit file size": oversized,
		"32-bit file size": tooLarge,
		"missing padding":  unpadded,
	}

	for label, data := range truncated {
		_, err := readCPIO(data)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("%s: expected truncation, got %v", label, err)
		}
	}
}
