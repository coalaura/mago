package arm64

import (
	"bytes"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	iscBlock           = 4096
	iscGUID            = "69646961-6700-11AA-AA11-00306543ECAC"
	apfsGUID           = "7C3457EF-0000-11AA-AA11-00306543ECAC"
	recoveryGUID       = "52637672-7900-11AA-AA11-00306543ECAC"
	iscChecksumModulus = uint64(0xffffffff)
	apfsRoleRecovery   = 4
	apfsRolePreboot    = 16

	// Byte offsets from the start of nx_superblock_t, including obj_phys_t.
	nxDescBlocks = 0x68
	nxDescBase   = 0x70
	nxOmapOID    = 0xa0
	nxFSOIDs     = 0xb8
)

// bootGroup records directory entries without checking signatures.
type bootGroup struct {
	objects                               [len(prebootObjects)]bool
	iscGroup, iscPolicyDir                bool
	system, data, active                  int
	normal, paired                        bool
	normalFile, pairFiles, systemRecovery bool
	payloads                              []bootExtents
}

// iscReader inspects APFS boot volumes without mounting them or reading policy file contents.
type iscReader struct {
	disk              io.ReaderAt
	base, blocks, xid uint64
	remaining         int
	selected          bootGroup
	recoveryGroups    map[string]bool
}

type iscMapping struct {
	xid, block  uint64
	flags, size uint32
}

type iscMap map[uint64]iscMapping
type iscDirectory map[uint64]map[string]uint64

type bootPartition struct {
	kind      string
	base, end uint64 // byte range, exclusive end
}

var apfsRoleNames = map[uint16]string{
	1:                "System",
	apfsRoleRecovery: "Recovery",
	apfsRolePreboot:  "Preboot",
	64:               "Data",
	192:              "Update",
}

func (group bootGroup) matches() bool {
	return group.system == 1 && group.data == 1 && group.active == 1
}

func (partition bootPartition) reader(disk io.ReaderAt) *iscReader {
	return &iscReader{
		disk:      disk,
		base:      partition.base,
		blocks:    (partition.end - partition.base) / iscBlock,
		remaining: 16384,
	}
}

func (reader *iscReader) raw(block uint64) ([]byte, error) {
	if block >= reader.blocks || reader.remaining <= 0 {
		return nil, fmt.Errorf("iSC block %#x out of bounds or traversal limit exceeded", block)
	}

	reader.remaining--
	data := make([]byte, iscBlock)
	_, err := reader.disk.ReadAt(data, int64(reader.base+block*iscBlock))

	return data, err
}

func (reader *iscReader) object(block uint64, kind uint16) ([]byte, error) {
	data, err := reader.raw(block)
	if err != nil {
		return nil, err
	}

	if le.Uint16(data[24:]) != kind || le.Uint64(data) != iscChecksum(data) || le.Uint64(data[16:]) > reader.xid {
		return nil, fmt.Errorf("unexpected iSC metadata at disk offset %#x (expected type %d)", reader.base+block*iscBlock, kind)
	}

	return data, nil
}

func (reader *iscReader) checkpoint() ([]byte, error) {
	header, err := reader.raw(0)
	if err != nil {
		return nil, err
	}

	if string(header[32:36]) != "NXSB" || le.Uint32(header[36:]) != iscBlock || le.Uint64(header) != iscChecksum(header) {
		return nil, errors.New("invalid iSC container header or unsupported block size")
	}

	start := le.Uint64(header[nxDescBase:])
	count := uint64(le.Uint32(header[nxDescBlocks:]))

	if count&(1<<31) != 0 {
		return nil, fmt.Errorf("unsupported noncontiguous iSC checkpoint descriptors (base=%#x count=%#x)", start, count)
	}

	if count == 0 || count > 4096 || start >= reader.blocks || count > reader.blocks-start {
		return nil, fmt.Errorf("invalid iSC checkpoint descriptor area (base=%#x count=%d blocks=%d)", start, count, reader.blocks)
	}

	var latest []byte

	for index := range count {
		descriptor, err := reader.raw(start + index)
		if err != nil {
			return nil, err
		}

		if string(descriptor[32:36]) != "NXSB" || le.Uint16(descriptor[24:]) != 1 || !bytes.Equal(header[72:88], descriptor[72:88]) {
			continue
		}

		xid := le.Uint64(descriptor[16:])
		if xid > reader.xid && le.Uint64(descriptor) == iscChecksum(descriptor) {
			latest = descriptor
			reader.xid = xid
		}
	}

	if latest == nil || le.Uint64(latest[40:]) > reader.blocks || le.Uint32(latest[36:]) != iscBlock {
		return nil, errors.New("no usable iSC checkpoint")
	}

	reader.blocks = le.Uint64(latest[40:])

	return latest, nil
}

func (objects iscMap) resolve(oid uint64) (uint64, error) {
	mapping, ok := objects[oid]
	if !ok || mapping.flags&1 != 0 {
		return 0, fmt.Errorf("unmapped APFS object %#x", oid)
	}

	if mapping.flags&0xc != 0 || mapping.size != iscBlock {
		return 0, fmt.Errorf("unsupported APFS mapping %#x flags=%#x size=%d", oid, mapping.flags, mapping.size)
	}

	return mapping.block, nil
}

// Object maps use physical children and fixed-size keys. The file-system
// tree uses virtual children and variable-size keys. Limit cycles and IO
// even if a disk has internally consistent but hostile metadata.
func (reader *iscReader) walk(root uint64, objects iscMap, visit func([]byte, []byte) error) error {
	seen := make(map[uint64]struct{})

	var node func(uint64, int) error

	node = func(oid uint64, depth int) error {
		_, visited := seen[oid]
		if depth > 12 || visited {
			return errors.New("cyclic or oversized iSC tree")
		}

		seen[oid] = struct{}{}
		block := oid

		if objects != nil {
			var err error

			block, err = objects.resolve(oid)
			if err != nil {
				return err
			}
		}

		kind := uint16(3)

		if depth == 0 {
			kind = 2
		}

		data, err := reader.object(block, kind)
		if err != nil {
			return err
		}

		flags := le.Uint16(data[32:])

		leaf := flags&2 != 0
		fixed := flags&4 != 0
		rootNode := flags&1 != 0
		level := le.Uint16(data[34:])

		if le.Uint64(data[8:]) != oid || rootNode != (depth == 0) || leaf != (level == 0) || fixed != (objects == nil) {
			return fmt.Errorf("unexpected APFS node %#x flags=%#x", oid, flags)
		}

		end := len(data)

		if depth == 0 {
			end -= 40
		}

		count := int(le.Uint32(data[36:]))
		toc := 56 + int(le.Uint16(data[40:]))
		keys := toc + int(le.Uint16(data[42:]))
		step := 8

		if fixed {
			step = 4
		}

		if count < 0 || count > iscBlock/step || toc+step*count > keys || keys > end {
			return errors.New("invalid APFS table of contents")
		}

		for index := range count {
			entry := data[toc+index*step:]
			keyStart := keys + int(le.Uint16(entry))
			keySize := 16
			valueStart := end - int(le.Uint16(entry[2:]))
			valueSize := 16

			if !fixed {
				keySize = int(le.Uint16(entry[2:]))
				valueStart = end - int(le.Uint16(entry[4:]))
				valueSize = int(le.Uint16(entry[6:]))
			} else if !leaf {
				valueSize = 8
			}

			keyEnd := keyStart + keySize
			valueEnd := valueStart + valueSize

			if keySize < 8 || keyEnd > valueStart || valueEnd > end {
				return fmt.Errorf("bad APFS record at block %#x", block)
			}

			value := data[valueStart:valueEnd]

			if leaf {
				err = visit(data[keyStart:keyEnd], value)
			} else {
				if valueSize != 8 {
					return errors.New("unsupported APFS child pointer")
				}

				err = node(le.Uint64(value), depth+1)
			}

			if err != nil {
				return err
			}
		}

		return nil
	}

	return node(root, 0)
}

func (reader *iscReader) objectMap(block uint64) (iscMap, error) {
	data, err := reader.object(block, 11)
	if err != nil {
		return nil, err
	}

	objects := make(iscMap)

	err = reader.walk(le.Uint64(data[48:]), nil, func(key, value []byte) error {
		oid := le.Uint64(key)
		xid := le.Uint64(key[8:])

		if xid <= reader.xid && xid > objects[oid].xid {
			if len(objects) >= 131072 {
				return errors.New("iSC object map limit exceeded")
			}

			objects[oid] = iscMapping{xid: xid, block: le.Uint64(value[8:]), flags: le.Uint32(value), size: le.Uint32(value[4:])}
		}

		return nil
	})

	return objects, err
}

func (reader *iscReader) directory(volume []byte, files *prebootFiles) (iscDirectory, error) {
	objects, err := reader.objectMap(le.Uint64(volume[128:]))
	if err != nil {
		return nil, err
	}

	dirs := make(iscDirectory)
	entries := 0
	hashed := le.Uint64(volume[56:])&9 != 0
	nameOffset := 10

	if hashed {
		nameOffset = 12
	}

	err = reader.walk(le.Uint64(volume[136:]), objects, func(key, value []byte) error {
		header := le.Uint64(key)
		if header>>60 != 9 {
			if files != nil {
				return files.collect(header, key, value)
			}

			return nil
		}

		parent := header & ((1 << 60) - 1)

		if len(key) < nameOffset || len(value) < 18 {
			return errors.New("short APFS directory entry")
		}

		nameSize := int(le.Uint16(key[8:]))

		if hashed {
			nameSize &= 1023
		}

		if nameSize < 2 || nameOffset+nameSize != len(key) || key[len(key)-1] != 0 {
			return errors.New("invalid APFS directory name length")
		}

		entries++
		if entries > 65536 {
			return errors.New("iSC directory limit exceeded")
		}

		if dirs[parent] == nil {
			dirs[parent] = map[string]uint64{}
		}

		name := strings.ToUpper(string(key[nameOffset : len(key)-1]))
		if _, ok := dirs[parent][name]; ok {
			return errors.New("ambiguous iSC directory entry")
		}

		id := le.Uint64(value)
		if id == 0 {
			return errors.New("invalid APFS directory entry ID")
		}

		dirs[parent][name] = id

		return nil
	})

	return dirs, err
}

func (dirs iscDirectory) report(group string, w io.Writer, selected *bootGroup) error {
	root := dirs[2]
	// A newly formatted volume can have the root record under parent 1
	// without any children under the root directory (file ID 2).
	if len(root) == 0 && dirs[1]["ROOT"] != 2 {
		return errors.New("missing root directory in iSCPreboot")
	}

	var groups []string

	for key := range root {
		if uuidName.MatchString(key) {
			groups = append(groups, key)
		}
	}

	groupCount := len(groups)

	if group != "" && root[group] == 0 {
		groups = append(groups, group)
	}

	sort.Strings(groups)
	fmt.Fprintf(w, "iSCPreboot root entries=%d UUID directories=%d\n", len(root), groupCount)

	for _, directory := range groups {
		id := root[directory]
		policy := dirs[id]["LOCALPOLICY"]

		var (
			normal   int
			recovery int
			other    int
		)

		if policy != 0 {
			for name := range dirs[policy] {
				switch {
				case strings.HasSuffix(name, ".RECOVERY.IMG4"):
					recovery++
				case strings.HasSuffix(name, ".IMG4"):
					normal++
				default:
					other++
				}
			}
		}

		fmt.Fprintf(w, "group=%s selected=%t directory=%t LocalPolicy=%t img4=%d recovery.img4=%d other=%d\n", directory, directory == group, id != 0, policy != 0, normal, recovery, other)

		if directory == group {
			selected.normal = id != 0 && normal > 0
			selected.paired = id != 0 && recovery > 0
		}

		if directory == group && normal == 0 {
			fmt.Fprintln(w, "VMApple | no normal LocalPolicy entry for selected group. Boot slot repair and NVRAM migration do not provision one.")
		}
	}

	if group == "" {
		fmt.Fprintln(w, "No selected boot-volume available. Supply --nvram-from to preview the original selection.")
	}

	fmt.Fprintln(w, "Counts are directory entries only. Policy contents and validity were not checked.")

	return nil
}

func (reader *iscReader) volumes(group string, w io.Writer, inspectPreboot bool) error {
	checkpoint, err := reader.checkpoint()
	if err != nil {
		return err
	}

	fmt.Fprintf(w, "APFS checkpoint xid=%d descriptor base=%#x count=%d\n", reader.xid, le.Uint64(checkpoint[nxDescBase:]), le.Uint32(checkpoint[nxDescBlocks:]))

	objects, err := reader.objectMap(le.Uint64(checkpoint[nxOmapOID:]))
	if err != nil {
		return fmt.Errorf("container object map: %w", err)
	}

	var inventoryErr error

	for index := range 100 {
		oid := le.Uint64(checkpoint[nxFSOIDs+8*index:])
		if oid == 0 {
			continue
		}

		block, err := objects.resolve(oid)
		if err != nil {
			return err
		}

		volume, err := reader.object(block, 13)
		if err != nil {
			return err
		}

		if string(volume[32:36]) != "APSB" || le.Uint64(volume[8:]) != oid {
			return errors.New("invalid APFS volume superblock")
		}

		role := le.Uint16(volume[964:])

		if !inspectPreboot {
			// apfs_superblock_t: volume UUID, group ID, file and snapshot counts.
			volumeID := guid(volume[240:256], false)

			groupID := guid(volume[1008:1024], false)
			if groupID == group && group != "" {
				switch role {
				case 1:
					reader.selected.system++
				case 64:
					reader.selected.data++
				}
			}

			fileCount := le.Uint64(volume[184:])
			snapshots := le.Uint64(volume[216:])
			fmt.Fprintf(w, "APFS volume oid=%#x role=%#x (%s) uuid=%s group=%s selected_group=%t files=%d snapshots=%d\n", oid, role, apfsRoleNames[role], volumeID, groupID, groupID == group, fileCount, snapshots)

			if role == apfsRolePreboot || role == apfsRoleRecovery {
				label := apfsRoleNames[role]
				files := newPrebootFiles()

				dirs, err := reader.directory(volume, files)
				if err != nil {
					inventoryErr = errors.Join(inventoryErr, fmt.Errorf("%s directory tree: %w", label, err))

					continue
				}

				files.report(reader, dirs, group, label, w)
			}

			continue
		}

		fmt.Fprintf(w, "APFS volume oid=%#x role=%#x block=%#x\n", oid, role, block)

		nameBytes, _, _ := bytes.Cut(volume[704:960], []byte{0})
		name := string(nameBytes)

		if role != apfsRolePreboot || (!strings.EqualFold(name, "iSCPreboot") && !strings.EqualFold(name, "Preboot")) {
			continue
		}

		files := newPrebootFiles()

		dirs, err := reader.directory(volume, files)
		if err != nil {
			return fmt.Errorf("iSCPreboot directory tree: %w", err)
		}

		files.policies(dirs, group, reader.recoveryGroups, &reader.selected)

		return dirs.report(group, w, &reader.selected)
	}

	if !inspectPreboot {
		return inventoryErr
	}

	return errors.New("no iSCPreboot volume located")
}

func inspectBootGroup(dir, group string, w io.Writer) (bootGroup, error) {
	var state bootGroup

	disk, err := os.Open(filepath.Join(dir, "root.img"))
	if err != nil {
		return state, err
	}

	defer disk.Close()

	err = inspectInventory(disk, restoreDisks[1].size, group, w, &state)
	if err == nil && group != "" {
		fmt.Fprintf(w, "VMApple | boot group matches=%t normal_policy_entry=%t paired_recovery_entry=%t (entry checks only)\n", state.matches(), state.normal, state.paired)

		if state.matches() && !state.normal {
			fmt.Fprintln(w, "VMApple | System, Data and active Preboot match. Preserve this VM for guest policy provisioning. Repeating boot-slot repair cannot supply the missing policy.")
		}
	}

	return state, err
}

func inspectISCReader(disk io.ReaderAt, size int64, group string, w io.Writer) error {
	return inspectInventory(disk, size, group, w, &bootGroup{})
}

func inspectInventory(disk io.ReaderAt, size int64, group string, w io.Writer, state *bootGroup) error {
	partitions, err := bootPartitions(disk, size)
	if err != nil {
		return err
	}

	var (
		mainSeen     bool
		isc          *iscReader
		inventoryErr error
	)

	var payloads []bootExtents

	recoveryGroups := make(map[string]bool)

	for _, partition := range partitions {
		reader := partition.reader(disk)

		if partition.kind == "iSC" {
			if isc != nil {
				return errors.New("ambiguous iSC partitions")
			}

			isc = reader

			continue
		}

		fmt.Fprintf(w, "APFS inventory partition=%s base=%#x blocks=%d\n", partition.kind, partition.base, reader.blocks)

		err = reader.volumes(group, w, false)

		for _, payload := range reader.selected.payloads {
			payload.partition = partition.kind
			payloads = append(payloads, payload)
		}

		if partition.kind == "recovery" {
			for key := range reader.recoveryGroups {
				recoveryGroups[key] = true
			}
		}

		if partition.kind == "main" {
			if mainSeen {
				return errors.New("ambiguous main APFS partitions")
			}

			mainSeen = true
			*state = reader.selected
		}

		if err != nil {
			inventoryErr = errors.Join(inventoryErr, fmt.Errorf("%s inventory: %w", partition.kind, err))
			fmt.Fprintf(w, "Inventory incomplete for %s: %v\n", partition.kind, err)
		}
	}

	if isc == nil {
		return errors.New("iSC partition not found in primary GPT")
	}

	fmt.Fprintf(w, "iSC read-only base=%#x blocks=%d\n", isc.base, isc.blocks)

	isc.recoveryGroups = recoveryGroups
	err = isc.volumes(group, w, true)
	state.payloads = payloads
	state.iscGroup = isc.selected.iscGroup
	state.iscPolicyDir = isc.selected.iscPolicyDir
	state.normal = isc.selected.normal
	state.paired = isc.selected.paired
	state.normalFile = isc.selected.normalFile
	state.pairFiles = isc.selected.pairFiles
	state.systemRecovery = isc.selected.systemRecovery

	return errors.Join(inventoryErr, err)
}

func bootPartitions(disk io.ReaderAt, size int64) ([]bootPartition, error) {
	var header [512]byte

	_, err := disk.ReadAt(header[:], 512)
	if err != nil {
		return nil, err
	}

	headerSize := le.Uint32(header[12:])
	if string(header[:8]) != "EFI PART" || headerSize < 92 || headerSize > 512 {
		return nil, errors.New("invalid primary GPT")
	}

	sum := le.Uint32(header[16:])
	clear(header[16:20])

	if crc32.ChecksumIEEE(header[:headerSize]) != sum {
		return nil, errors.New("GPT header checksum mismatch")
	}

	start := le.Uint64(header[72:])
	count := le.Uint32(header[80:])
	width := le.Uint32(header[84:])
	sectors := uint64(size / 512)

	if start < 2 || start > sectors || count == 0 || count > 1024 || width != 128 {
		return nil, errors.New("unsupported GPT layout")
	}

	table := make([]byte, count*width)

	_, err = disk.ReadAt(table, int64(start*512))
	if err != nil {
		return nil, err
	}

	if crc32.ChecksumIEEE(table) != le.Uint32(header[88:]) {
		return nil, errors.New("GPT table checksum mismatch")
	}

	tableEnd := start + uint64((count*width+511)/512)

	var partitions []bootPartition

	for len(table) > 0 {
		entry := table[:width]
		table = table[width:]

		var kind string

		switch guid(entry[:16], true) {
		case iscGUID:
			kind = "iSC"
		case apfsGUID:
			kind = "main"
		case recoveryGUID:
			kind = "recovery"
		default:
			continue
		}

		first := le.Uint64(entry[32:])
		last := le.Uint64(entry[40:])

		if first < tableEnd || last < first || last >= sectors {
			return nil, fmt.Errorf("%s outside disk", kind)
		}

		partition := bootPartition{kind: kind, base: first * 512, end: (last + 1) * 512}

		for _, previous := range partitions {
			if previous.base < partition.end && partition.base < previous.end {
				return nil, errors.New("overlapping GPT partitions")
			}
		}

		partitions = append(partitions, partition)
	}

	return partitions, nil
}

func bootRanges(dir string) (string, error) {
	disk, err := os.Open(filepath.Join(dir, "root.img"))
	if err != nil {
		return "", err
	}

	defer disk.Close()

	partitions, err := bootPartitions(disk, restoreDisks[1].size)
	if err != nil {
		return "", err
	}

	ranges := make([]string, 0, len(partitions))

	for _, partition := range partitions {
		ranges = append(ranges, fmt.Sprintf("%s:%d:%d", partition.kind, partition.base, partition.end))
	}

	return strings.Join(ranges, ","), nil
}

func iscChecksum(data []byte) uint64 {
	var (
		sum  uint64
		sums uint64
	)

	for offset := 8; offset < len(data); offset += 4 {
		sum += uint64(le.Uint32(data[offset:]))
		sums += sum
	}

	low := iscChecksumModulus - (sum+sums)%iscChecksumModulus
	return low | (iscChecksumModulus-(sum+low)%iscChecksumModulus)<<32
}
