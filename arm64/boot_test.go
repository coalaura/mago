package arm64

import (
	"bytes"
	"encoding/asn1"
	"encoding/binary"
	"hash/crc32"
	"os"
	"strings"
	"testing"
)

const testBootROM = "another ROM.bin"

func TestDiskBootFirmware(t *testing.T) {
	t.Chdir(t.TempDir())

	err := os.WriteFile(testBootROM, []byte{1, 2, 3, 4}, 0600)
	if err != nil {
		t.Fatal(err)
	}

	got, err := firmwarePath(t.Context(), testBootROM)
	if err != nil || got != testBootROM {
		t.Fatal(got, err)
	}

	_, err = os.Stat(firmwareDir())
	if !os.IsNotExist(err) {
		t.Fatal("created a separate probe identity")
	}

	err = os.Truncate(testBootROM, 7)
	if err != nil {
		t.Fatal(err)
	}

	_, err = firmwarePath(t.Context(), testBootROM)
	if err == nil {
		t.Fatal("unaligned firmware")
	}

	got = booterVersion([]byte("\x00iBoot-10151.140.19\x00extra"))
	if got != "iBoot-10151.140.19" {
		t.Fatal(got)
	}

	got = booterVersion([]byte("iBoot-\n"))
	if got != "unknown" {
		t.Fatal(got)
	}
}

func TestRawBootSlots(t *testing.T) {
	ticket, err := asn1.Marshal(testManifest{Magic: "IM4M", Version: 0})
	if err != nil {
		t.Fatal(err)
	}

	makeImage := func(kind string) []byte {
		t.Helper()

		payload, err := asn1.Marshal(im4p{"IM4P", kind, "1", []byte{1, 2, 3}})
		if err != nil {
			t.Fatal(err)
		}

		wrapped, err := image4(payload, ticket)
		if err != nil {
			t.Fatal(err)
		}

		return wrapped
	}

	llb := makeImage("illb")
	logo := makeImage("logo")
	invalidPayloads := [][]byte{nil, llb, logo, append(bytes.Clone(llb), logo[:len(logo)-1]...)}

	for _, data := range invalidPayloads {
		_, err := bootPayload(data)
		if err == nil {
			t.Fatal("accepted incomplete or misordered firmware")
		}
	}

	disk := make([]byte, bootHeaderArea+2*bootSlotSize)
	order := binary.LittleEndian

	for slot := range 2 {
		header := disk[slot*4096:]
		base := bootHeaderArea + slot*bootSlotSize
		copy(header, "HUFA")
		order.PutUint32(header[4:], 1)
		order.PutUint32(header[8:], uint32(slot+1))
		order.PutUint32(header[12:], uint32(base))
		copy(disk[base:], llb)
		copy(disk[base+len(llb):], logo)

		err := inspectBootSlots(bytes.NewReader(disk))
		if err != nil {
			t.Fatal(err)
		}

		order.PutUint32(header[4:], 0)

		err = inspectBootSlots(bytes.NewReader(disk))
		if err == nil {
			t.Fatal("uncommitted slot")
		}

		order.PutUint32(header[4:], 1)
		order.PutUint32(header[12:], 0xffffffff)

		err = inspectBootSlots(bytes.NewReader(disk))
		if err == nil {
			t.Fatal("invalid offset")
		}
	}
}

func TestBootVariables(t *testing.T) {
	order := binary.LittleEndian
	bank := bytes.Repeat([]byte{0xff}, bootBankSize)
	copy(bank, "3VVN")
	order.PutUint32(bank[4:], bootBankSize)
	order.PutUint32(bank[8:], 9)

	rest := bank[24:]

	add := func(name, value string, state byte) {
		name += "\x00"
		order.PutUint16(rest, 0x55aa)
		rest[2] = state
		order.PutUint32(rest[8:], uint32(len(name)))
		order.PutUint32(rest[12:], uint32(len(value)))
		order.PutUint32(rest[32:], crc32.ChecksumIEEE([]byte(value)))
		copy(rest[36:], name+value)
		rest = rest[36+len(name)+len(value):]
	}

	add("auto-boot", "false", 0x3c)
	add("auto-boot", "true", 0x7f)
	add("private", "secret", 0x7f)
	add("iboot-failure-reason", "\x11\x22", 0x7f)
	add("bootdelay", "\x01", 0x7f)
	bank[len(bank)-len(rest)-1] ^= 1

	got := bootVariables(bank)
	if got != "generation=9 auto-boot=true iboot-failure-reason=1122 bootdelay=invalid CRC" {
		t.Fatal(got)
	}

	order.PutUint16(rest, 0x55aa)

	got = bootVariables(bank)
	if !strings.Contains(got, "invalid record lengths") {
		t.Fatal(got)
	}

	got = bootVariables(bank[:4])
	if got != "empty or unrecognized bank" {
		t.Fatal(got)
	}
}
