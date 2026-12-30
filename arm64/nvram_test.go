package arm64

import (
	"bytes"
	"encoding/hex"
	"hash/adler32"
	"hash/crc32"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testStore(t *testing.T, duplicate bool) []byte {
	t.Helper()
	data := bytes.Repeat([]byte{255}, bootBankSize)
	copy(data, "3VVN")
	le.PutUint32(data[4:], bootBankSize)
	le.PutUint32(data[8:], 7)
	r := data[24:]

	add := func(id, key string, value []byte, state byte) {
		key += "\x00"
		le.PutUint16(r, 0x55aa)
		r[2] = state
		le.PutUint32(r[8:], uint32(len(key)))
		le.PutUint32(r[12:], uint32(len(value)))

		b, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
		if err != nil {
			t.Fatal(err)
		}

		copy(r[16:], b)
		le.PutUint32(r[32:], crc32.ChecksumIEEE(value))
		copy(r[36:], key)
		copy(r[36+len(key):], value)
		r = r[36+len(key)+len(value):]
	}

	add(systemID, "boot-volume", []byte("old"), 0x3f)
	add("D2DDA040-F877-9243-B4A3-1E7304206516", "boot-volume", []byte(strings.Repeat(iscTestGroup+":", 2)+iscTestGroup), 0x7f)
	add(commonID, "data", []byte{0, 0, 255, 255, 1}, 0x7f)
	add(iscTestGroup, "custom", []byte("ok"), 0x7f)

	if duplicate {
		add(commonID, "data", nil, 0x7f)
	}

	return data
}

func TestNVV3Conversion(t *testing.T) {
	store := testStore(t, false)

	bank, info, err := convertNVV3(store)
	if err != nil || info.gen != 7 || info.count != 3 || volumeGroup(info.volume) != iscTestGroup {
		t.Fatal(info, err)
	}

	if !bytes.HasPrefix(bank[48:], []byte("data=\xff\x02\xff\x82\x01\x00"+iscTestGroup+":custom=ok\x00")) {
		t.Fatal("incorrect encoding or namespace")
	}

	if !bytes.Equal(appendCHRP(nil, bytes.Repeat([]byte{255}, 127)), []byte{255, 254, 255, 129, 0}) {
		t.Fatal("run length overflow")
	}

	bank[128] ^= 1

	_, err = parseCHRP(bank)
	if err == nil {
		t.Fatal("missing Adler check")
	}

	_, _, err = convertNVV3(testStore(t, true))
	if err == nil {
		t.Fatal("duplicate variable accepted")
	}

	offsets := [...]int{0, 4, 24 + 8 + 3, 24 + 36 + len("boot-volume\x00old") + 32}

	for _, offset := range offsets {
		store[offset] ^= 128

		_, _, err = convertNVV3(store)
		if err == nil {
			t.Fatalf("invalid store accepted at %d", offset)
		}

		store[offset] ^= 128
	}
}

func TestMigrationRanges(t *testing.T) {
	source := make([]byte, bootStateOffset+512)
	copy(bankPair(source), testStore(t, false))
	source[bootStateOffset+13] = 99
	live := bytes.Clone(source)

	changes, _, err := planNVRAM(live, live)
	if err != nil || len(changes) != 1 {
		t.Fatal("fresh migration", err)
	}

	live[bootStateOffset+13] = 0
	live[1] = 0x42
	pair := bankPair(live)
	clear(pair)

	for index := range chrpBankCount {
		bank := pair[index*chrpSize : (index+1)*chrpSize]
		chrpLayout(bank, true)
		le.PutUint32(bank[20:], uint32(index+5))
		copy(bank[48:], "boot-command=recover-system\x00iboot-failure-reason=0x65\x00")
		le.PutUint32(bank[16:], adler32.Checksum(bank[20:]))
	}

	changes, _, err = planNVRAM(live, source)
	if err != nil || len(changes) != 2 {
		t.Fatal("recovery migration", err)
	}

	path := filepath.Join(t.TempDir(), "aux.img")

	err = os.WriteFile(path, live, 0600)
	if err != nil {
		t.Fatal(err)
	}

	file, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}

	defer file.Close()

	err = commitAux(file, live, "aux-before-nvram-*.img", changes)
	if err != nil {
		t.Fatal(err)
	}

	files, _ := filepath.Glob(filepath.Join(filepath.Dir(path), "aux-before-nvram-*.img"))
	if len(files) != 1 {
		t.Fatal(files)
	}

	before, err := os.ReadFile(files[0])
	if err != nil || !bytes.Equal(before, live) {
		t.Fatal("backup", err)
	}

	after, err := os.ReadFile(path)
	if err != nil || after[1] != 0x42 || after[bootStateOffset+13] != 99 || !bytes.Equal(bankPair(after), changes[0].data) {
		t.Fatal("wrong migration ranges", err)
	}

	_, _, err = planNVRAM(after, source)
	if err == nil {
		t.Fatal("migrated twice")
	}

	copy(pair[48:], "unknown=")
	le.PutUint32(pair[16:], adler32.Checksum(pair[20:chrpSize]))

	_, _, err = planNVRAM(live, source)
	if err == nil {
		t.Fatal("unrelated state overwritten")
	}

	clear(pair)
	bankPair(source)[chrpSize] = 1

	_, _, err = planNVRAM(live, source)
	if err == nil {
		t.Fatal("second source bank ignored")
	}
}

func TestStartupTrial(t *testing.T) {
	makeBank := func(bank []byte, command string, offset int) {
		chrpLayout(bank, true)
		le.PutUint32(bank[20:], 25)
		copy(bank[systemStart+16:], "boot-volume="+strings.Repeat(iscTestGroup+":", 2)+iscTestGroup+"\x00")
		copy(bank[offset:], command+"iboot-failure-reason=0x2\x00test=\xff\x01\x00")
		le.PutUint32(bank[16:], adler32.Checksum(bank[20:]))
	}

	systemOffset := systemStart + 16 + 123
	pair := make([]byte, chrpBankCount*chrpSize)
	makeBank(pair[:chrpSize], "boot-command=recover\x00", systemOffset)
	makeBank(pair[chrpSize:], "boot-command=recover-system\x00", 48)
	original := bytes.Clone(pair)
	want := make([]byte, len(pair))
	makeBank(want[:chrpSize], "", systemOffset)
	makeBank(want[chrpSize:], "", 48)

	got, err := startupTrial(pair)
	if err != nil || !bytes.Equal(pair, original) || !bytes.Equal(got, want) {
		t.Fatal("trial changed unrelated records", err)
	}

	badCommands := [...]string{"boot-command=custom\x00", "boot-command=recover\x00boot-command=recover\x00"}

	badPair := bytes.Clone(pair)

	for _, bad := range badCommands {
		clear(badPair[:chrpSize])
		makeBank(badPair[:chrpSize], bad, 48)

		_, err = startupTrial(badPair)
		if err == nil {
			t.Fatal("accepted", bad)
		}
	}

	pair[20]++

	_, err = startupTrial(pair)
	if err == nil {
		t.Fatal("accepted bad checksum")
	}
}

func TestFreshMigrationTrial(t *testing.T) {
	aux := make([]byte, restoreDisks[0].size)
	copy(bankPair(aux), testStore(t, false))

	changes, info, err := planNVRAM(aux, aux)
	if err != nil || len(changes) != 1 || volumeGroup(info.volume) != iscTestGroup {
		t.Fatal(info, err)
	}

	pair := changes[0].data
	before := bytes.Clone(pair)
	trial, err := startupTrial(pair)

	if err != nil || !bytes.Equal(pair, before) || !bytes.Equal(trial[chrpSize:], before[chrpSize:]) {
		t.Fatal("blank bank changed", err)
	}

	pair[len(pair)-1] = 1

	_, err = startupTrial(pair)
	if err == nil {
		t.Fatal("accepted corrupt second bank")
	}
}

func TestFreshPolicyGate(t *testing.T) {
	dir := t.TempDir()
	aux := make([]byte, restoreDisks[0].size)

	bank, _, err := convertNVV3(testStore(t, false))
	if err != nil {
		t.Fatal(err)
	}

	// Insert a command before the common data and preserve all other records.
	part := bank[48:systemStart]
	cmd := "boot-command=recover\x00"
	copy(part[len(cmd):], part)
	copy(part, cmd)

	le.PutUint32(bank[16:], adler32.Checksum(bank[20:]))

	before, err := parseCHRP(bank)
	if err != nil || before.command != "recover" {
		t.Fatal(before, err)
	}

	copy(bankPair(aux), bank)

	err = os.WriteFile(filepath.Join(dir, "aux.img"), aux, 0600)
	if err != nil {
		t.Fatal(err)
	}

	state := bootGroup{system: 1, data: 1, active: 1, paired: true}
	if selectProvisionedMacOS(dir, before, state) == nil {
		t.Fatal("paired recovery alone passed policy gate")
	}

	state.normal = true

	if selectProvisionedMacOS(dir, before, state) == nil {
		t.Fatal("unconfirmed policy size passed startup gate")
	}

	state.normalFile = true

	err = selectProvisionedMacOS(dir, before, state)
	if err != nil {
		t.Fatal(err)
	}

	saved, err := filepath.Glob(filepath.Join(dir, "aux-before-first-boot-*.img"))
	if err != nil || len(saved) != 1 {
		t.Fatal(saved, err)
	}

	backup, err := os.ReadFile(saved[0])
	if err != nil || !bytes.Equal(aux, backup) {
		t.Fatal("missing original AUX", err)
	}

	after, err := readAux(dir, "aux.img")
	if err != nil {
		t.Fatal(err)
	}

	info, err := currentCHRP(bankPair(after), false)
	if err != nil || info.volume != before.volume || info.command != "" || info.gen != before.gen {
		t.Fatal(info, err)
	}

	if selectProvisionedMacOS(dir, before, state) == nil {
		t.Fatal("accepted stale inventory")
	}
}
