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
