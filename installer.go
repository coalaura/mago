package main

import (
	"archive/tar"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"compress/zlib"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/ulikunitz/xz"
)

const (
	maxPayload = 384 << 20
	app        = "Install macOS Tahoe.app"
	program    = app + "/Contents/Resources/startosinstall"
	support    = app + "/Contents/SharedSupport/SharedSupport.dmg"
)

type xarMember struct {
	Name     string      `xml:"name"`
	Children []xarMember `xml:"file"`
	Offset   int64       `xml:"data>offset"`
	Length   int64       `xml:"data>length"`
}

type cpioMember struct {
	name    string
	mode    int64
	mtime   int64
	content []byte
}

func decompress(data []byte, kind uint32, limit int64) ([]byte, error) {
	var (
		stream io.Reader = bytes.NewReader(data)
		err    error
	)

	switch kind {
	case 1:
	case 0x80000005:
		stream, err = zlib.NewReader(stream)
	case 0x80000006:
		stream = bzip2.NewReader(stream)
	case 0x80000008:
		stream, err = (xz.ReaderConfig{DictCap: 128 << 20}).NewReader(stream)
	case 0x1f8b:
		stream, err = gzip.NewReader(stream)
	default:
		return nil, fmt.Errorf("unknown compression 0x%x", kind)
	}

	if err != nil {
		return nil, err
	}

	closer, ok := stream.(io.Closer)
	if ok {
		defer closer.Close()
	}

	output, err := io.ReadAll(io.LimitReader(stream, limit+1))
	if int64(len(output)) > limit {
		return nil, errors.New("oversized compressed data")
	}

	return output, err
}

func installerPayload(file *os.File, size int64) ([]byte, error) {
	header, err := readAt(file, 0, 28)
	if err != nil {
		return nil, err
	}

	offset := int64(big.Uint16(header[4:]))
	length := int64(big.Uint64(header[8:]))
	plain := int64(big.Uint64(header[16:]))

	if string(header[:4]) != "xar!" || big.Uint16(header[6:]) != 1 || offset < 28 || offset > 4096 || length <= 0 || length > 16<<20 || plain <= 0 || plain > 64<<20 {
		return nil, errors.New("unexpected installer XAR header")
	}

	footer, err := readAt(file, size-512, 4)
	if err != nil || string(footer) != "koly" {
		return nil, errors.New("missing installer disk footer")
	}

	packed, err := readAt(file, offset, length)
	if err != nil {
		return nil, err
	}

	toc, err := decompress(packed, 0x80000005, plain)
	if err != nil || int64(len(toc)) != plain {
		return nil, errors.New("invalid XAR table")
	}

	decoder := xml.NewDecoder(bytes.NewReader(toc))

	var payload xarMember

	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return nil, err
		}

		start, ok := token.(xml.StartElement)
		if !ok || start.Name.Local != "file" {
			continue
		}

		var entry xarMember

		err = decoder.DecodeElement(&entry, &start)
		if err != nil {
			return nil, err
		}

		queue := []xarMember{entry}

		for len(queue) > 0 {
			item := queue[0]
			queue = append(queue[1:], item.Children...)

			if item.Name != "Payload" {
				continue
			}

			if payload.Name != "" {
				return nil, errors.New("duplicate installer payload")
			}

			payload = item
		}
	}

	if payload.Length <= 0 || payload.Length > maxPayload || payload.Offset < 0 || payload.Offset > size-offset-length-payload.Length {
		return nil, errors.New("invalid Payload extent")
	}

	data, err := readAt(file, offset+length+payload.Offset, payload.Length)
	if err != nil {
		return nil, err
	}

	if bytes.HasPrefix(data, []byte("pbzx")) {
		if len(data) < 12 {
			return nil, io.ErrUnexpectedEOF
		}

		data = data[12:]

		var result []byte

		for len(data) > 0 {
			if len(data) < 16 {
				return nil, io.ErrUnexpectedEOF
			}

			count := int64(big.Uint64(data))
			packed := int64(big.Uint64(data[8:]))
			data = data[16:]

			if count <= 0 || count > maxPayload-int64(len(result)) || packed < 1 || packed > int64(len(data)) {
				return nil, errors.New("invalid pbzx extent")
			}

			part := data[:packed]
			if bytes.HasPrefix(part, []byte("\xfd7zXZ")) {
				part, err = decompress(part, 0x80000008, count)
			}

			if err != nil || int64(len(part)) != count {
				return nil, errors.New("bad pbzx length")
			}

			result = append(result, part...)
			data = data[packed:]
		}

		data = result
	}

	switch {
	case bytes.HasPrefix(data, []byte("\x1f\x8b")):
		return decompress(data, 0x1f8b, maxPayload)
	case bytes.HasPrefix(data, []byte("BZh")):
		return decompress(data, 0x80000006, maxPayload)
	case bytes.HasPrefix(data, []byte("\xfd7zXZ")):
		return decompress(data, 0x80000008, maxPayload)
	}

	return data, nil
}

func readCPIO(raw []byte) ([]cpioMember, error) {
	var result []cpioMember

	for len(raw) >= 76 && len(result) < 100000 {
		var paddingMask uint64

		header := 76
		base := 8
		ranges := [4][2]int{{18, 24}, {48, 59}, {59, 65}, {65, 76}}

		magic := string(raw[:6])
		if magic == "070701" || magic == "070702" {
			header = 110
			paddingMask = 3
			base = 16
			ranges = [4][2]int{{14, 22}, {46, 54}, {94, 102}, {54, 62}}
		} else if magic != "070707" {
			return nil, errors.New("unknown cpio header")
		}

		if len(raw) < header {
			return nil, io.ErrUnexpectedEOF
		}

		// The old ASCII format has 11-digit octal fields (33 bits).
		// Keep offsets wide until the entry is known to fit in raw.
		var fields [4]uint64

		for index, span := range ranges {
			field, err := strconv.ParseUint(string(raw[span[0]:span[1]]), base, 33)
			if err != nil {
				return nil, err
			}

			fields[index] = field
		}

		nameSize := fields[2]
		if nameSize < 2 || nameSize > 4096 {
			return nil, errors.New("invalid cpio name size")
		}

		limit := uint64(len(raw))
		nameEnd := uint64(header) + nameSize
		start := (nameEnd + paddingMask) &^ paddingMask

		fileSize := fields[3]
		if start > limit || fileSize > limit-start {
			return nil, io.ErrUnexpectedEOF
		}

		if raw[nameEnd-1] != 0 {
			return nil, errors.New("unterminated cpio name")
		}

		name := strings.TrimPrefix(string(raw[header:nameEnd-1]), "./")
		if name == "TRAILER!!!" {
			return result, nil
		}

		end := start + fileSize
		content := raw[start:end]

		if magic == "070702" {
			var sum uint32

			for _, value := range content {
				sum += uint32(value)
			}

			expected, err := strconv.ParseUint(string(raw[102:110]), 16, 32)
			if err != nil || uint32(expected) != sum {
				return nil, errors.New("cpio checksum mismatch")
			}
		}

		if name != "" && name != "." {
			if strings.ContainsRune(name, 0) || path.IsAbs(name) || strings.Contains("/"+name+"/", "/../") {
				return nil, errors.New("unsafe cpio path")
			}

			result = append(result, cpioMember{path.Clean(name), int64(fields[0]), int64(fields[1]), content})
		}

		next := (end + paddingMask) &^ paddingMask
		if next > limit {
			return nil, io.ErrUnexpectedEOF
		}

		raw = raw[next:]
	}

	return nil, errors.New("missing cpio trailer")
}

func appArchive(raw []byte) ([]byte, error) {
	entries, err := readCPIO(raw)
	if err != nil {
		return nil, err
	}

	var (
		prefix string
		found  bool
	)

	for _, entry := range entries {
		if entry.name != program && !strings.HasSuffix(entry.name, "/"+program) {
			continue
		}

		if found || entry.mode&0170000 != 0100000 || len(entry.content) == 0 {
			return nil, errors.New("invalid startosinstall")
		}

		prefix = strings.TrimSuffix(entry.name, program)
		found = true
	}

	if !found {
		return nil, errors.New("missing startosinstall")
	}

	members := map[string]int64{}

	for _, entry := range entries {
		if entry.name != prefix+app && !strings.HasPrefix(entry.name, prefix+app+"/") {
			continue
		}

		name := strings.TrimPrefix(entry.name, prefix)

		_, ok := members[name]
		if ok {
			return nil, errors.New("duplicate app entry")
		}

		members[name] = entry.mode & 0170000
	}

	if members[app+"/Contents/Info.plist"] != 0100000 {
		return nil, errors.New("missing app Info.plist")
	}

	var output bytes.Buffer

	writer := tar.NewWriter(&output)

	for _, entry := range entries {
		if !strings.HasPrefix(entry.name, prefix) {
			continue
		}

		name := strings.TrimPrefix(entry.name, prefix)
		kind, ok := members[name]

		if !ok || name == support {
			continue
		}

		for parent := path.Dir(name); parent != "."; parent = path.Dir(parent) {
			mode, known := members[parent]
			if known && mode != 0040000 {
				return nil, errors.New("invalid installer parent")
			}
		}

		header := &tar.Header{Name: name, Mode: entry.mode & 0777, ModTime: time.Unix(entry.mtime, 0)}

		switch kind {
		case 0040000:
			header.Typeflag = tar.TypeDir
		case 0100000:
			header.Typeflag = tar.TypeReg
			header.Size = int64(len(entry.content))

			if name == program {
				header.Mode |= 0111
			}
		case 0120000:
			header.Typeflag = tar.TypeSymlink
			header.Linkname = string(entry.content)

			dest := path.Join(path.Dir(name), header.Linkname)

			if header.Linkname == "" || path.IsAbs(header.Linkname) || !strings.HasPrefix(dest, app+"/") || name == path.Dir(support) {
				return nil, errors.New("unsafe app link")
			}
		default:
			return nil, errors.New("unsupported app member")
		}

		err = writer.WriteHeader(header)
		if err != nil {
			return nil, err
		}

		if header.Size != 0 {
			_, err = writer.Write(entry.content)
			if err != nil {
				return nil, err
			}
		}
	}

	// Close pads the last file and appends the two end-of-archive blocks.
	err = writer.Close()
	if err != nil {
		return nil, err
	}

	return output.Bytes(), nil
}
