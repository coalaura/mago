package arm64

import (
	"bytes"
	"hash/crc32"
	"strings"
	"testing"
)

const (
	iscTestGroup = "AA012345-6789-4ABC-8DEF-0123456789AB"
	iscTestStart = 5 * iscBlock
)

type iscDescriptorCase struct {
	base  uint64
	count uint32
	want  string
}

func TestBootInventory(t *testing.T) {
	disk := iscFixture(true)
	header := disk[512:1024]
	entry := disk[1024:1152]
	copy(entry, []byte{0xef, 0x57, 0x34, 0x7c, 0x00, 0x00, 0xaa, 0x11})
	le.PutUint32(header[88:], crc32.ChecksumIEEE(entry))
	clear(header[16:20])
	le.PutUint32(header[16:], crc32.ChecksumIEEE(header[:92]))

	volume := disk[iscTestStart+5*iscBlock : iscTestStart+6*iscBlock]
	le.PutUint16(volume[964:], 1)
	le.PutUint64(volume[216:], 3)
	copy(volume[1008:], []byte{0xaa, 1, 0x23, 0x45, 0x67, 0x89, 0x4a, 0xbc, 0x8d, 0xef, 1, 0x23, 0x45, 0x67, 0x89, 0xab})
	le.PutUint64(volume, iscChecksum(volume))

	parts, err := bootPartitions(bytes.NewReader(disk), int64(len(disk)))
	if err != nil || len(parts) != 1 || parts[0].kind != "main" || parts[0].end != uint64(len(disk)) {
		t.Fatal(parts, err)
	}

	var out bytes.Buffer

	err = parts[0].reader(bytes.NewReader(disk)).volumes(iscTestGroup, &out, false)
	if err != nil || !strings.Contains(out.String(), "selected_group=true files=0 snapshots=3") || strings.Contains(out.String(), "iSCPreboot") {
		t.Fatal(out.String(), err)
	}
}

func TestISCReadOnly(t *testing.T) {
	formats := [...]bool{false, true}
	expectedOutput := [...]string{
		"checkpoint xid=7",
		"selected=true directory=true LocalPolicy=true img4=1 recovery.img4=0",
		"selected=false directory=true LocalPolicy=true img4=0 recovery.img4=1",
	}
	corruptOffsets := [...]int{528, 1024, iscTestStart + 128, iscTestStart + 9*iscBlock + 56}

	for _, hashed := range formats {
		disk := iscFixture(hashed)
		before := bytes.Clone(disk)

		var out bytes.Buffer

		err := inspectISCReader(bytes.NewReader(disk), int64(len(disk)), iscTestGroup, &out)
		if err != nil {
			t.Fatal(err)
		}

		for _, expected := range expectedOutput {
			if !strings.Contains(out.String(), expected) {
				t.Fatal(out.String())
			}
		}

		if !bytes.Equal(before, disk) || strings.Contains(strings.ToLower(out.String()), "sensitive") {
			t.Fatal("modified disk or disclosed file name")
		}

		for _, offset := range corruptOffsets {
			disk[offset] ^= 1

			err = inspectISCReader(bytes.NewReader(disk), int64(len(disk)), iscTestGroup, &out)
			if err == nil {
				t.Fatalf("accepted corruption at %x", offset)
			}

			disk[offset] ^= 1
		}
	}
}

func TestISCRejectsBadIndexes(t *testing.T) {
	keySizes := [...]uint16{0, 7, 0xffff}

	for _, size := range keySizes {
		disk := iscFixture(true)
		leaf := disk[iscTestStart+9*iscBlock : iscTestStart+10*iscBlock]
		le.PutUint16(leaf[58:], size)
		le.PutUint64(leaf, iscChecksum(leaf))

		err := inspectISCReader(bytes.NewReader(disk), int64(len(disk)), iscTestGroup, &bytes.Buffer{})
		if err == nil {
			t.Fatal("invalid key")
		}
	}
}

func TestISCDescriptorBounds(t *testing.T) {
	cases := [...]iscDescriptorCase{
		{base: 1, count: 0, want: "invalid iSC checkpoint"},
		{base: 11, count: 2, want: "invalid iSC checkpoint"},
		{base: ^uint64(0), count: 2, want: "invalid iSC checkpoint"},
		{base: 1, count: 0x80000002, want: "noncontiguous"},
	}

	for _, test := range cases {
		disk := iscFixture(true)
		header := disk[iscTestStart : iscTestStart+iscBlock]
		le.PutUint64(header[112:], test.base)
		le.PutUint32(header[104:], test.count)
		le.PutUint64(header, iscChecksum(header))

		err := inspectISCReader(bytes.NewReader(disk), int64(len(disk)), iscTestGroup, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), test.want) {
			t.Fatalf("base=%#x count=%#x: %v", test.base, test.count, err)
		}
	}
}

func TestISCEmptyRoot(t *testing.T) {
	var out bytes.Buffer

	dirs := iscDirectory{1: {"ROOT": 2}}

	err := dirs.report(iscTestGroup, &out, &bootGroup{})
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(out.String(), "selected=true directory=false LocalPolicy=false") {
		t.Fatal(out.String())
	}

	err = (iscDirectory{}).report(iscTestGroup, &out, &bootGroup{})
	if err == nil {
		t.Fatal("accepted a missing root")
	}
}

// One primary GPT entry, two checkpoints, two object maps and a two-level
// virtual file tree. Simulate a later, uncommitted mapping to a bad block.
func iscFixture(hashed bool) []byte {
	disk := make([]byte, iscTestStart+12*iscBlock)
	header := disk[512:1024]
	partition := disk[1024:1152]
	copy(header, "EFI PART")
	le.PutUint32(header[12:], 92)
	le.PutUint64(header[72:], 2)
	le.PutUint32(header[80:], 1)
	le.PutUint32(header[84:], 128)
	copy(partition, []byte{0x61, 0x69, 0x64, 0x69, 0x00, 0x67, 0xaa, 0x11, 0xaa, 0x11, 0, 0x30, 0x65, 0x43, 0xec, 0xac})
	le.PutUint64(partition[32:], iscTestStart/512)
	le.PutUint64(partition[40:], uint64(len(disk)/512-1))
	le.PutUint32(header[88:], crc32.ChecksumIEEE(partition))
	le.PutUint32(header[16:], crc32.ChecksumIEEE(header[:92]))

	block := func(index int) []byte {
		start := iscTestStart + index*iscBlock
		return disk[start : start+iscBlock]
	}

	obj := func(i int, oid uint64, kind uint16) []byte {
		b := block(i)
		le.PutUint64(b[8:], oid)
		le.PutUint64(b[16:], 7)
		le.PutUint16(b[24:], kind)

		return b
	}

	for i := range 3 {
		b := obj(i, 1, 1)
		copy(b[32:], "NXSB")
		le.PutUint32(b[36:], iscBlock)
		le.PutUint64(b[40:], 12)
		// Encode the field sequence independently of the reader. Include
		// the adjacent fields so an offset error cannot silently pass.
		le.PutUint64(b[88:], 2050)  // next OID
		le.PutUint64(b[96:], 8)     // next XID
		le.PutUint32(b[104:], 2)    // descriptor blocks
		le.PutUint32(b[108:], 1)    // data blocks
		le.PutUint64(b[112:], 1)    // descriptor base
		le.PutUint64(b[152:], 1025) // spaceman
		le.PutUint64(b[160:], 3)    // object map
		le.PutUint32(b[180:], 1)    // max file systems
		le.PutUint64(b[184:], 1024) // volume OID

		if i != 2 {
			le.PutUint64(b[16:], 5)
			le.PutUint64(b[160:], 11)
		}
	}

	omap := func(i int, maps [][3]uint64) {
		le.PutUint64(obj(i, uint64(i), 11)[48:], uint64(i+1))
		b := obj(i+1, uint64(i+1), 2)
		le.PutUint16(b[32:], 7)
		le.PutUint32(b[36:], uint32(len(maps)))
		le.PutUint16(b[42:], 32)

		for j, m := range maps {
			off := 56 + j*4
			le.PutUint16(b[off:], uint16(j*16))
			le.PutUint16(b[off+2:], uint16(16+j*16))
			key := b[88+j*16:]
			value := b[iscBlock-40-16*(j+1):]
			le.PutUint64(key, m[0])
			le.PutUint64(key[8:], m[1])
			le.PutUint32(value[4:], iscBlock)
			le.PutUint64(value[8:], m[2])
		}
	}

	omap(3, [][3]uint64{{1024, 7, 5}})
	vol := obj(5, 1024, 13)
	copy(vol[32:], "APSB")
	copy(vol[704:], "iSCPreboot")
	le.PutUint16(vol[964:], 16)

	if hashed {
		le.PutUint64(vol[56:], 1)
	}

	le.PutUint64(vol[128:], 6)
	le.PutUint64(vol[136:], 2048)
	omap(6, [][3]uint64{{2048, 7, 8}, {2049, 5, 11}, {2049, 7, 9}, {2049, 8, 11}})
	root := obj(8, 2048, 2)
	le.PutUint16(root[32:], 1)
	le.PutUint16(root[34:], 1)
	le.PutUint32(root[36:], 1)
	le.PutUint16(root[42:], 8)

	offsets := [...]int{58, 60, 62}

	for _, offset := range offsets {
		le.PutUint16(root[offset:], 8)
	}

	le.PutUint64(root[iscBlock-48:], 2049)
	b := obj(9, 2049, 3)
	le.PutUint16(b[32:], 2)
	le.PutUint16(b[42:], 64)
	pos := 0

	entry := func(parent, id uint64, name string) {
		n := int(le.Uint32(b[36:]))
		le.PutUint32(b[36:], uint32(n+1))
		off := 10

		if hashed {
			off = 12
		}

		key := b[120+pos:]
		le.PutUint64(key, 9<<60|parent)
		le.PutUint16(key[8:], uint16(len(name)+1))
		copy(key[off:], name)
		length := off + len(name) + 1

		fields := [...]int{pos, length, 18 * (n + 1), 18}

		for index, field := range fields {
			le.PutUint16(b[56+8*n+index*2:], uint16(field))
		}

		le.PutUint64(b[iscBlock-18*(n+1):], id)
		pos += length
	}

	entry(2, 3, iscTestGroup)
	entry(3, 4, "LocalPolicy")
	entry(4, 5, "sensitive.img4")
	entry(2, 6, "00000000-0000-0000-0000-000000000001")
	entry(6, 7, "LocalPolicy")
	entry(7, 8, "private.recovery.img4")

	for i := range 10 {
		le.PutUint64(block(i), iscChecksum(block(i)))
	}

	return disk
}

func TestSelectedPolicyInventory(t *testing.T) {
	selected := bootGroup{system: 1, data: 1, active: 1}
	if !selected.matches() {
		t.Fatal("selected group not recognized")
	}

	invalidGroups := [...]bootGroup{
		{system: 1, active: 1},
		{data: 1, active: 1},
		{system: 1, data: 1},
		{system: 2, data: 1, active: 1},
	}

	for _, group := range invalidGroups {
		if group.matches() {
			t.Fatal("accepted incomplete or ambiguous group")
		}
	}

	dirs := iscDirectory{
		2: {iscTestGroup: 3},
		3: {"LOCALPOLICY": 4},
		4: {"A.RECOVERY.IMG4": 5},
	}

	var out bytes.Buffer

	err := dirs.report(iscTestGroup, &out, &selected)
	if err != nil || !selected.paired || selected.normal {
		t.Fatal(out.String(), err)
	}

	dirs[4]["B.IMG4"] = 6

	err = dirs.report(iscTestGroup, &out, &selected)
	if err != nil || !selected.paired || !selected.normal {
		t.Fatal(out.String(), err)
	}
}
