package arm64

import (
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// The probe child writes one ordered list of final iSC sectors to a private
// stdout pipe. Never route it through the console, runtime log or report.
// Validate the whole stream before interpreting even one APFS block.
const trialRecord = 8 + 512
const maxTrialSectors = (128 << 20) / 512
const trialInventoryMissing = "VMApple | trial iSC inventory unavailable"

type trialISC struct {
	data     []byte
	overflow bool
}

type trialDisk struct {
	io.ReaderAt
	sectors map[int64][]byte
}

func (s *trialISC) Write(p []byte) (int, error) {
	if !s.overflow && len(p) <= 16+maxTrialSectors*trialRecord-len(s.data) {
		s.data = append(s.data, p...)
	} else {
		s.overflow = true
	}

	return len(p), nil
}

func (s *trialISC) view(disk io.ReaderAt, part bootPartition) *trialDisk {
	if s.overflow || len(s.data) < 16 || string(s.data[:8]) != "MAGOiSC1" || part.kind != "iSC" || part.end <= part.base || part.end > 1<<62 {
		return nil
	}

	count := binary.LittleEndian.Uint64(s.data[8:])
	if count > maxTrialSectors || len(s.data) != 16+int(count)*trialRecord {
		return nil
	}

	d := &trialDisk{disk, make(map[int64][]byte, count)}

	var last uint64

	for off := 16; off < len(s.data); off += trialRecord {
		pos := binary.LittleEndian.Uint64(s.data[off:])
		if pos%512 != 0 || pos < part.base || pos >= part.end || part.end-pos < 512 || pos <= last {
			return nil
		}

		d.sectors[int64(pos)] = s.data[off+8 : off+trialRecord]
		last = pos
	}

	return d
}

func (d *trialDisk) ReadAt(buf []byte, off int64) (int, error) {
	n, err := d.ReaderAt.ReadAt(buf, off)

	for i := 0; i < n; {
		pos := off + int64(i)
		base := pos &^ 511
		step := min(512-int(pos-base), n-i)

		sector := d.sectors[base]
		if sector != nil {
			copy(buf[i:i+step], sector[pos-base:])
		}

		i += step
	}

	return n, err
}

func (s *trialISC) inspect(dir, group string, before bootGroup) string {
	defer clear(s.data)

	disk, err := os.Open(filepath.Join(dir, "root.img"))
	if err != nil {
		return trialInventoryMissing
	}

	defer disk.Close()

	parts, err := bootPartitions(disk, restoreDisks[1].size)
	if err != nil {
		return trialInventoryMissing
	}

	var view *trialDisk

	for _, part := range parts {
		if part.kind == "iSC" {
			if view != nil {
				return trialInventoryMissing
			}

			view = s.view(disk, part)
			if view == nil {
				return trialInventoryMissing
			}
		}
	}

	var after bootGroup

	if view == nil || group == "" || inspectInventory(view, restoreDisks[1].size, group, io.Discard, &after) != nil || !after.matches() {
		return trialInventoryMissing
	}

	return fmt.Sprintf("VMApple | trial iSC sectors=%d normal_before=%t normal_trial=%t paired_before=%t paired_trial=%t group_dir=%t policy_dir=%t normal_entry=%t paired_entry=%t (original group metadata, writes discarded)", len(view.sectors), before.normalFile, after.normalFile, before.pairFiles, after.pairFiles, after.iscGroup, after.iscPolicyDir, after.normal, after.paired)
}
