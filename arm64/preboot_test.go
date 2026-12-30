package arm64

import (
	"bytes"
	"strings"
	"testing"
)

func TestPrebootSelectorAndSizes(t *testing.T) {
	data := make([]byte, 2*iscBlock)
	hash := strings.Repeat("AB", 48)
	copy(data[iscBlock:], hash)
	before := bytes.Clone(data)
	reader := &iscReader{disk: bytes.NewReader(data), blocks: 2, remaining: 8}
	dirs := iscDirectory{
		2: {iscTestGroup: 3},
		3: {"BOOT": 4, "PRIVATE": 100},
		4: {"ACTIVE": 5, hash: 6},
		6: {"USR": 7},
		7: {"STANDALONE": 8},
		8: {"FIRMWARE": 9},
		9: {"IBOOT.IMG4": 10},
	}

	files := newPrebootFiles()
	sizes := map[uint64]uint64{5: 96, 10: 418899}

	for id, size := range sizes {
		inode := make([]byte, 152)
		le.PutUint16(inode[80:], 0x81a4)
		le.PutUint64(inode[8:], id+100)
		le.PutUint16(inode[92:], 2)
		inode[96] = 4
		le.PutUint16(inode[98:], 3)
		inode[100] = apfsDataStreamField
		le.PutUint16(inode[102:], 40)
		le.PutUint64(inode[112:], size)

		err := files.collect(apfsInodeRecord<<60|id, nil, inode)
		if err != nil {
			t.Fatal(err)
		}
	}

	extent := make([]byte, 24)
	le.PutUint64(extent, iscBlock)
	le.PutUint64(extent[8:], 1)

	err := files.collect(apfsFileExtentRecord<<60|105, make([]byte, 16), extent)
	if err != nil {
		t.Fatal(err)
	}

	files.firstBlock[110] = 1

	var out bytes.Buffer

	files.report(reader, dirs, iscTestGroup, "Preboot", &out)

	if reader.selected.active != 1 || !reader.selected.objects[0] || reader.selected.objects[1] {
		t.Fatal("missing active selection")
	}

	report := out.String()

	matches := strings.Contains(report, "active=hex matches=true")
	hasSizes := strings.Contains(report, "iBoot=418899B kernel=missing")
	hasOffset := strings.Contains(report, "iBoot_first_offset=0x1000")
	hasPrivateData := strings.Contains(report, hash) || strings.Contains(report, "PRIVATE")

	if !matches || !hasSizes || !hasOffset || hasPrivateData || !bytes.Equal(before, data) {
		t.Fatal(report)
	}

	delete(dirs[4], hash)
	out.Reset()
	files.report(reader, dirs, iscTestGroup, "Preboot", &out)

	if !strings.Contains(out.String(), "matches=false candidates=0") {
		t.Fatal(out.String())
	}

	_, state := files.selector(reader, 0)
	if state != "missing" {
		t.Fatal(state)
	}

	files.firstBlock[105] = 2

	_, state = files.selector(reader, 5)
	if state != "unreadable" {
		t.Fatal(state)
	}

	err = files.collect(apfsInodeRecord<<60|6, nil, make([]byte, 12))
	if err == nil {
		t.Fatal("short inode")
	}
}

func TestMainPrebootReadOnly(t *testing.T) {
	disk := iscFixture(true)
	before := bytes.Clone(disk)
	reader := &iscReader{disk: bytes.NewReader(disk), base: iscTestStart, blocks: 12, remaining: 128}

	var out bytes.Buffer

	err := reader.volumes(iscTestGroup, &out, false)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(out.String(), "Preboot read-only") || !strings.Contains(out.String(), "selected=true boot=false") || !bytes.Equal(before, disk) {
		t.Fatal(out.String())
	}
}

func TestPolicyTimeline(t *testing.T) {
	log := "Retrieving production UCRT failed, private\nSkipping local policy generation.\nNVRAM set X:boot-volume = " + strings.Repeat(iscTestGroup+":", 2) + iscTestGroup + "\n"

	var wide bytes.Buffer

	for index := range len(log) {
		wide.Write([]byte{log[index], 0})
	}

	logs := []string{log, wide.String()}

	for _, data := range logs {
		var out bytes.Buffer

		err := policyTimeline(strings.NewReader(data), iscTestGroup, 0, nil, &out)
		if err != nil {
			t.Fatal(err)
		}

		report := out.String()
		skipped := strings.Contains(report, "line=2 event=generation_skipped")
		matches := strings.Contains(report, "last_boot_group_matches=true")
		preceded := strings.Contains(report, "UCRT failure preceded")

		if strings.Contains(report, "private") || !skipped || !matches || !preceded {
			t.Fatal(report)
		}
	}
}

func TestBootReadCorrelation(t *testing.T) {
	var reads bootReads

	candidates := []bootExtents{{"main", "Preboot", 16, 32}, {"recovery", "Recovery", 128, 256}}
	reads.observe([]byte("VMApple | boot payload partition=main offset=0x10 bytes=512"))
	reads.observe([]byte("VMApple | boot attempt=2 trial=false"))
	reads.observe([]byte("VMApple | boot payload partition=main offset=0x20 bytes=512"))

	if reads.match(candidates) != "unknown" {
		t.Fatal("combined separate attempts")
	}

	reads.observe([]byte("VMApple | boot payload partition=recovery offset=0x80 bytes=512"))
	reads.observe([]byte("VMApple | boot payload partition=recovery offset=0x100 bytes=512"))

	if reads.match(candidates) != "recovery/Recovery" {
		t.Fatal(reads)
	}

	reads.observe([]byte("VMApple | boot payload partition=main offset=0x10 bytes=512"))

	if reads.match(candidates) != "ambiguous" {
		t.Fatal("ambiguous read classified")
	}
}
