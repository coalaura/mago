package arm64

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

const (
	apfsInodeRecord      = 3
	apfsFileExtentRecord = 8
	apfsDataStreamField  = 8

	prebootFirmwarePath = "usr/standalone/firmware/"
	prebootCachesPath   = "System/Library/Caches/"
)

type prebootFile struct {
	stream, size uint64
}

type prebootFiles struct {
	inodes     map[uint64]prebootFile
	firstBlock map[uint64]uint64
}

type prebootObject struct {
	label, path  string
	reportOffset bool
}

var prebootObjects = [...]prebootObject{
	{"iBoot", prebootFirmwarePath + "iBoot.img4", true},
	{"kernel", prebootCachesPath + "com.apple.kernelcaches/kernelcache", true},
	{"tree", prebootFirmwarePath + "devicetree.img4", false},
	{"trust", prebootFirmwarePath + "FUD/StaticTrustCache.img4", false},
	{"root_hash", prebootFirmwarePath + "root_hash.img4", false},
	{"ticket", prebootCachesPath + "apticket.der", false},
}

func (files *prebootFiles) collect(header uint64, key, value []byte) error {
	id := header & ((1 << 60) - 1)

	switch header >> 60 {
	case apfsInodeRecord:
		if len(value) < 92 {
			return errors.New("short Preboot inode")
		}

		if le.Uint16(value[80:])&0xf000 != 0x8000 || len(value) == 92 {
			return nil
		}

		if len(value) < 96 {
			return errors.New("short Preboot inode fields")
		}

		count := int(le.Uint16(value[92:]))

		fieldOffset := 96 + 4*count
		if fieldOffset > len(value) {
			return errors.New("invalid Preboot field table")
		}

		for index := range count {
			field := value[96+4*index:]

			size := int(le.Uint16(field[2:]))
			if fieldOffset+size > len(value) {
				return errors.New("invalid Preboot inode field")
			}

			if field[0] == apfsDataStreamField && size >= 40 {
				if _, ok := files.inodes[id]; ok || len(files.inodes) >= 65536 {
					return errors.New("ambiguous or excessive Preboot streams")
				}

				files.inodes[id] = prebootFile{stream: le.Uint64(value[8:]), size: le.Uint64(value[fieldOffset:])}
			}

			fieldOffset += (size + 7) &^ 7
		}
	case apfsFileExtentRecord:
		if len(key) != 16 || len(value) != 24 {
			return errors.New("invalid Preboot extent")
		}

		if le.Uint64(key[8:]) != 0 {
			return nil
		}

		if _, ok := files.firstBlock[id]; ok || len(files.firstBlock) >= 65536 {
			return errors.New("ambiguous or excessive Preboot extents")
		}

		block := le.Uint64(value[8:])

		length := le.Uint64(value)
		if length < iscBlock || length>>56 != 0 || le.Uint64(value[16:]) != 0 {
			block = 0
		}

		files.firstBlock[id] = block
	}

	return nil
}

func (files *prebootFiles) selector(reader *iscReader, id uint64) (string, string) {
	if id == 0 {
		return "", "missing"
	}

	file := files.inodes[id]
	block := files.firstBlock[file.stream]

	if block == 0 || file.stream == 0 || (file.size != 48 && (file.size < 96 || file.size > 98)) {
		return "", "unsupported"
	}

	data, err := reader.raw(block)
	if err != nil {
		return "", "unreadable"
	}

	data = data[:file.size]
	if len(data) == 48 {
		return strings.ToUpper(hex.EncodeToString(data)), "binary"
	}

	key := strings.ToUpper(string(bytes.TrimRight(data, "\r\n\x00")))
	if !hashDirectory(key) {
		return "", "invalid"
	}

	return key, "hex"
}

func (dirs iscDirectory) lookup(id uint64, path string) uint64 {
	for name := range strings.SplitSeq(path, "/") {
		if id == 0 {
			return 0
		}

		id = dirs[id][strings.ToUpper(name)]
	}

	return id
}

// Only the active selector is read. Boot objects are reported by presence, size and selected offsets.
func (files *prebootFiles) report(reader *iscReader, dirs iscDirectory, group, label string, w io.Writer) {
	root := dirs[2]

	var groups []string

	for key := range root {
		if uuidName.MatchString(key) {
			groups = append(groups, key)
		}
	}

	sort.Strings(groups)
	fmt.Fprintf(w, "%s read-only UUIDs=%d selected_directory=%t (entry and size checks only)\n", label, len(groups), group != "" && root[group] != 0)

	for index, key := range groups {
		if index >= 32 && key != group {
			continue
		}

		groupID := root[key]

		boot := dirs.lookup(groupID, "boot")
		active, format := files.selector(reader, dirs.lookup(boot, "active"))

		if label == "Preboot" && key == group && active != "" && dirs[boot][active] != 0 {
			reader.selected.active++

			for index, object := range prebootObjects {
				id := dirs.lookup(dirs[boot][active], object.path)
				reader.selected.objects[index] = id != 0 && files.inodes[id].size > 0
			}
		}

		var hashes []string

		if boot != 0 {
			for name := range dirs[boot] {
				if hashDirectory(name) {
					hashes = append(hashes, name)
				}
			}
		}

		sort.Strings(hashes)
		fmt.Fprintf(w, "%s group=%s selected=%t boot=%t active=%s matches=%t candidates=%d restore=%t cryptex=%t\n", label, key, key == group, boot != 0, format, active != "" && dirs[boot][active] != 0, len(hashes), dirs.lookup(groupID, "restore") != 0, dirs.lookup(groupID, "cryptex1/current") != 0)

		for candidate, name := range hashes {
			if candidate >= 8 && name != active {
				continue
			}

			fmt.Fprintf(w, "%s candidate=%d active_match=%t", label, candidate+1, name == active)

			payload := files.reportObjects(reader, dirs, dirs[boot][name], w)
			if payload.iBoot != 0 && payload.kernel != 0 && (label == "Recovery" || (key == group && name == active)) {
				if label == "Recovery" {
					if reader.recoveryGroups == nil {
						reader.recoveryGroups = make(map[string]bool)
					}

					reader.recoveryGroups[key] = true
				}

				payload.volume = label
				reader.selected.payloads = append(reader.selected.payloads, payload)
			}
		}
	}
}

func (files *prebootFiles) reportObjects(reader *iscReader, dirs iscDirectory, dir uint64, w io.Writer) bootExtents {
	var (
		payload bootExtents
		offsets strings.Builder
	)

	for _, object := range prebootObjects {
		id := dirs.lookup(dir, object.path)
		file, ok := files.inodes[id]

		switch {
		case id == 0:
			fmt.Fprintf(w, " %s=missing", object.label)
		case !ok:
			fmt.Fprintf(w, " %s=present-size-unknown", object.label)
		default:
			fmt.Fprintf(w, " %s=%dB", object.label, file.size)

			// Files can be fragmented, so report only the first mapped byte.
			block := files.firstBlock[file.stream]
			if object.reportOffset && file.size > 0 && file.stream != 0 && block > 0 && block < reader.blocks {
				offset := reader.base + iscBlock*block

				switch object.label {
				case "iBoot":
					payload.iBoot = offset
				case "kernel":
					payload.kernel = offset
				}

				fmt.Fprintf(&offsets, " %s_first_offset=%#x", object.label, offset)
			}
		}
	}

	fmt.Fprintln(w, offsets.String())

	return payload
}

func newPrebootFiles() *prebootFiles {
	return &prebootFiles{inodes: make(map[uint64]prebootFile), firstBlock: make(map[uint64]uint64)}
}

func hashDirectory(name string) bool {
	if len(name) != 96 {
		return false
	}

	var hash [48]byte

	_, err := hex.Decode(hash[:], []byte(name))

	return err == nil
}
