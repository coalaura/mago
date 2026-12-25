package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf16"
)

const (
	espType  = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
	dataType = "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7"
	apfsType = "7C3457EF-0000-11AA-AA11-00306543ECAC"
	hfsType  = "48465300-0000-11AA-AA11-00306543ECAC"
	block    = 4096
	gib      = 1 << 30
)

type extent struct {
	name string
	size int64
	data io.Reader

	// For external files, record the allocated offset so the disk descriptor can supply the contents.
	external *int64
}

type fileTree struct {
	children []*fileTree
	extent
}

type fatWriter struct {
	ctx          context.Context
	file         *os.File
	fat          []byte
	next, first  int64
	statusOffset int64
}

var (
	little = binary.LittleEndian
	big    = binary.BigEndian
)

func (writer *fatWriter) write(node *fileTree, parent int64, label string) (int64, error) {
	first := writer.next

	writer.next += max(1, (node.size+block-1)/block)
	if writer.next*4 > int64(len(writer.fat)) {
		return 0, errors.New("FAT overflow")
	}

	for index := first; index < writer.next; index++ {
		value := uint32(index + 1)

		if index+1 == writer.next {
			value = 0x0fffffff
		}

		little.PutUint32(writer.fat[index*4:], value)
	}

	offset := writer.first + (first-2)*block

	if node.external != nil {
		*node.external = offset

		return first, nil
	}

	if node.data != nil {
		if node.name == "STATUS.BIN" {
			writer.statusOffset = offset
		}

		_, err := io.CopyN(io.NewOffsetWriter(writer.file, offset), &cancelReader{writer.ctx, node.data}, node.size)
		return first, err
	}

	var rows []byte

	if parent != 0 {
		rows = append(rows, fatEntry(".          ", first, 0, 16)...)

		if parent == 2 {
			parent = 0
		}

		rows = append(rows, fatEntry("..         ", parent, 0, 16)...)
	} else if label != "EFI" {
		rows = append(rows, fatEntry(fmt.Sprintf("%-11s", label), 0, 0, 8)...)
	}

	for index, child := range node.children {
		alias := aliasFor(child.name, index+1)
		rows = append(rows, longName(child.name, alias)...)

		cluster, err := writer.write(child, first, label)
		if err != nil {
			return 0, err
		}

		attr := byte(32)

		if child.data == nil && child.external == nil {
			attr = 16
		}

		rows = append(rows, fatEntry(alias, cluster, child.size, attr)...)
	}

	if len(rows) >= block {
		return 0, errors.New("FAT directory too large")
	}

	_, err := writer.file.WriteAt(rows, offset)
	return first, err
}

func uuid() string {
	var raw [16]byte

	rand.Read(raw[:])

	raw[6] = raw[6]&15 | 64
	raw[8] = raw[8]&63 | 128

	return uuidText(raw[:])
}

func uuidText(raw []byte) string {
	return fmt.Sprintf("%X-%X-%X-%X-%X", raw[:4], raw[4:6], raw[6:8], raw[8:10], raw[10:])
}

func swapUUID(raw []byte) []byte {
	data := bytes.Clone(raw)

	slices.Reverse(data[:4])
	slices.Reverse(data[4:6])
	slices.Reverse(data[6:8])

	return data
}

func guid(id string) []byte {
	data, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	if err != nil || len(data) != 16 {
		return nil
	}

	return swapUUID(data)
}

func utf(value string) []byte {
	var data []byte

	for _, unit := range utf16.Encode([]rune(value)) {
		data = little.AppendUint16(data, unit)
	}

	return data
}

func readAt(file io.ReaderAt, pos, size int64) ([]byte, error) {
	data := make([]byte, size)

	_, err := file.ReadAt(data, pos)
	return data, err
}

func partition(file *os.File, label, kind, id string, sectors, capacity int64) error {
	if len(guid(id)) != 16 || capacity%512 != 0 || capacity < partitionStart+sectors*512+33*512 || capacity > 1024*gib {
		return errors.New("invalid partition geometry")
	}

	err := file.Truncate(capacity)
	if err != nil {
		return err
	}

	last := capacity/512 - 1
	mbr := make([]byte, 512)
	copy(mbr[446:], []byte{0, 0, 2, 0, 0xee, 255, 255, 255, 1})
	little.PutUint32(mbr[458:], uint32(last))
	little.PutUint16(mbr[510:], 0xaa55)

	_, err = file.WriteAt(mbr, 0)
	if err != nil {
		return err
	}

	rows := make([]byte, 16384)
	copy(rows, guid(kind))
	copy(rows[16:], guid(id))
	little.PutUint64(rows[32:], 2048)
	little.PutUint64(rows[40:], uint64(2048+sectors-1))
	copy(rows[56:128], utf(label))

	disk := guid(uuid())

	headerSectors := []int64{1, last}

	for _, pos := range headerSectors {
		table := int64(2)

		if pos == last {
			table = last - 32
		}

		header := make([]byte, 512)
		copy(header, "EFI PART")
		little.PutUint32(header[8:], 65536)
		little.PutUint32(header[12:], 92)
		little.PutUint64(header[24:], uint64(pos))
		little.PutUint64(header[32:], uint64(1+last-pos))
		little.PutUint64(header[40:], 34)
		little.PutUint64(header[48:], uint64(last-33))
		copy(header[56:], disk)
		little.PutUint64(header[72:], uint64(table))
		little.PutUint32(header[80:], 128)
		little.PutUint32(header[84:], 128)
		little.PutUint32(header[88:], crc32.ChecksumIEEE(rows))
		little.PutUint32(header[16:], crc32.ChecksumIEEE(header[:92]))

		_, err = file.WriteAt(rows, table*512)
		if err != nil {
			return err
		}

		_, err = file.WriteAt(header, pos*512)
		if err != nil {
			return err
		}
	}

	return nil
}

// An empty store ID is permitted only for this VM's single fresh guard.
func storeID(file *os.File, guard string) (string, error) {
	header, err := readAt(file, 512, 512)
	if err != nil {
		return "", err
	}

	check := little.Uint32(header[16:])
	clear(header[16:20])

	count := little.Uint32(header[80:])
	if string(header[:8]) != "EFI PART" || little.Uint32(header[12:]) != 92 || crc32.ChecksumIEEE(header[:92]) != check || little.Uint64(header[72:]) != 2 || count == 0 || count > 4096 || little.Uint32(header[84:]) != 128 {
		return "", errors.New("damaged primary GPT header")
	}

	rows, err := readAt(file, 1024, int64(count)*128)
	if err != nil {
		return "", err
	}

	if crc32.ChecksumIEEE(rows) != little.Uint32(header[88:]) {
		return "", errors.New("damaged GPT table")
	}

	var (
		store   string
		entries int
		fresh   bool
	)

	for len(rows) > 0 {
		entry := rows[:128]
		rows = rows[128:]

		if bytes.Equal(entry[:16], make([]byte, 16)) {
			continue
		}

		entries++

		if bytes.Equal(entry[:16], guid(dataType)) && bytes.Equal(entry[16:32], guid(guard)) {
			fresh = true
		}

		if bytes.Equal(entry[:16], guid(apfsType)) {
			if store != "" {
				return "", errors.New("multiple APFS stores")
			}

			store = uuidText(swapUUID(entry[16:32]))
		}
	}

	if fresh && entries == 1 {
		return "", nil
	}

	if store == "" || fresh {
		return "", errors.New("unexpected target partitions")
	}

	return store, nil
}

func fatEntry(alias string, first, size int64, kind byte) []byte {
	entry := make([]byte, 32)
	copy(entry, alias)
	entry[11] = kind
	little.PutUint16(entry[20:], uint16(first>>16))
	little.PutUint16(entry[24:], 33)
	little.PutUint16(entry[26:], uint16(first))
	little.PutUint32(entry[28:], uint32(size))

	return entry
}

func aliasFor(name string, index int) string {
	upper := strings.ToUpper(name)

	ext := filepath.Ext(upper)
	base := strings.TrimSuffix(upper, ext)
	ext = strings.TrimPrefix(ext, ".")

	if len(base) > 8 || len(ext) > 3 || strings.Contains(base, ".") || base == "" {
		base = fmt.Sprintf("OVM~%04d", index)
	}

	return fmt.Sprintf("%-8s%-3.3s", base, ext)
}

func longName(name, alias string) []byte {
	var sum byte

	for _, ch := range []byte(alias) {
		sum = (sum>>1 | sum<<7) + ch
	}

	raw := utf(name)
	if len(raw)%26 != 0 {
		raw = append(raw, 0, 0)
	}

	for len(raw)%26 != 0 {
		raw = append(raw, 255)
	}

	var result []byte

	for len(raw) > 0 {
		seq := byte(len(raw) / 26)

		if len(result) == 0 {
			seq |= 64
		}

		part := raw[len(raw)-26:]

		result = append(result, seq)
		result = append(result, part[:10]...)
		result = append(result, 15, 0, sum)
		result = append(result, part[10:22]...)
		result = append(result, 0, 0)
		result = append(result, part[22:]...)

		raw = raw[:len(raw)-26]
	}

	return result
}

func volume(ctx context.Context, path, label, id string, capacity int64, content map[string][]byte, extra ...extent) (int64, error) {
	for name, data := range content {
		extra = append(extra, extent{name: name, size: int64(len(data)), data: bytes.NewReader(data)})
	}

	slices.SortFunc(extra, func(left, right extent) int {
		return strings.Compare(left.name, right.name)
	})

	root := &fileTree{}

	var count int64

	for _, entry := range extra {
		if entry.size < 1 || entry.size >= 1<<32 {
			return 0, fmt.Errorf("invalid size for %s", entry.name)
		}

		count += (entry.size + block - 1) / block
		current := root

		for name := range strings.SplitSeq(entry.name, "/") {
			length := len(current.children)
			if length == 0 || current.children[length-1].name != name {
				current.children = append(current.children, &fileTree{name: name})
			}

			current = current.children[len(current.children)-1]
		}

		current.data = entry.data
		current.size = entry.size
		current.external = entry.external
	}

	count = max(66000, count+2048)
	sectors := (count + 129) / 128
	length := 32 + 2*sectors + 8*count

	if capacity == 0 {
		capacity = (4096 + length) * 512
	}

	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return 0, err
	}

	defer file.Close()

	err = markSparse(file)
	if err != nil {
		return 0, err
	}

	kind := dataType

	if label == "EFI" {
		kind = espType
	}

	err = partition(file, label, kind, id, length, capacity)
	if err != nil {
		return 0, err
	}

	boot := make([]byte, 1024)
	copy(boot, "\xeb\x58\x90OVMPROBE")
	copy(boot[11:], []byte{0, 2, 8, 32, 0, 2, 0, 0, 0, 0, 248, 0, 0, 63, 0, 255, 0})
	little.PutUint32(boot[28:], 2048)
	little.PutUint32(boot[32:], uint32(length))
	little.PutUint32(boot[36:], uint32(sectors))
	copy(boot[44:], []byte{2, 0, 0, 0, 1, 0, 6, 0})
	copy(boot[64:], []byte{128, 0, 41})
	copy(boot[67:], guid(id)[:4])
	copy(boot[71:], fmt.Sprintf("%-11sFAT32   ", label))
	little.PutUint16(boot[510:], 0xaa55)
	little.PutUint32(boot[512:], 0x41615252)
	little.PutUint32(boot[996:], 0x61417272)
	little.PutUint64(boot[1000:], ^uint64(0))
	little.PutUint32(boot[1020:], 0xaa550000)

	bootOffsets := []int64{0, 3072}

	for _, offset := range bootOffsets {
		_, err = file.WriteAt(boot, partitionStart+offset)
		if err != nil {
			return 0, err
		}
	}

	writer := fatWriter{ctx: ctx, file: file, fat: make([]byte, 512*sectors), next: 2, first: (2048 + 32 + 2*sectors) * 512}
	little.PutUint64(writer.fat, 0x0fffffff0ffffff8)

	_, err = writer.write(root, 0, label)
	if err != nil {
		return 0, err
	}

	fatSectors := []int64{2080, 2080 + sectors}

	for _, offset := range fatSectors {
		_, err = file.WriteAt(writer.fat, offset*512)
		if err != nil {
			return 0, err
		}
	}

	return writer.statusOffset, file.Sync()
}
