package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"howett.net/plist"

	"github.com/coalaura/mago/internal/host"
)

type recoveryCatalog struct {
	Resource recoveryResource `plist:"resource-fork"`
}

type recoveryResource struct {
	Tables []recoveryExtent `plist:"blkx"`
}

type recoveryExtent struct {
	Name, CFName string
	Data         []byte
}

func recoveryDisk(ctx context.Context, source, path string, script []byte) error {
	file, err := os.Open(source)
	if err != nil {
		return err
	}

	defer file.Close()

	info, err := file.Stat()
	if err != nil {
		return err
	}

	footer, err := readAt(file, info.Size()-512, 512)
	if err != nil || string(footer[:4]) != "koly" {
		return errors.New("invalid Recovery footer")
	}

	start := int64(big.Uint64(footer[24:]))
	length := int64(big.Uint64(footer[32:]))
	offset := int64(big.Uint64(footer[216:]))
	size := int64(big.Uint64(footer[224:]))

	if offset < 0 || size <= 0 || size > 32<<20 || offset > info.Size()-512-size || start < 0 || length <= 0 || start > info.Size()-512-length {
		return errors.New("invalid Recovery image extents")
	}

	catalog, err := readAt(file, offset, size)
	if err != nil {
		return err
	}

	var parsed recoveryCatalog

	_, err = plist.Unmarshal(catalog, &parsed)
	if err != nil {
		return err
	}

	var table []byte

	for _, item := range parsed.Resource.Tables {
		if len(parsed.Resource.Tables) == 1 || strings.Contains(strings.ToUpper(item.Name+" "+item.CFName), "APPLE_HFS") {
			if table != nil {
				return errors.New("ambiguous HFS partition")
			}

			table = item.Data
		}
	}

	if len(table) < 244 || string(table[:4]) != "mish" || len(table) != 204+40*int(big.Uint32(table[200:])) {
		return errors.New("invalid Recovery block map")
	}

	sectors := int64(big.Uint64(table[16:]))
	base := int64(big.Uint64(table[24:]))

	if sectors < 16384 || sectors > 16*gib/512 || base < 0 || base > length {
		return errors.New("invalid HFS length")
	}

	disk, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return err
	}

	defer disk.Close()

	err = host.MarkSparse(disk)
	if err != nil {
		return err
	}

	err = disk.Truncate(partitionStart + sectors*512)
	if err != nil {
		return err
	}

	var cursor int64

	for runs := table[204:]; ; runs = runs[40:] {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		if len(runs) < 40 {
			return errors.New("incomplete HFS partition")
		}

		kind := big.Uint32(runs)
		if kind == 0x7ffffffe {
			continue
		}

		if kind == 0xffffffff && len(runs) == 40 && cursor == sectors {
			break
		}

		span := int64(big.Uint64(runs[16:]))
		if cursor != int64(big.Uint64(runs[8:])) || span <= 0 || span > sectors-cursor {
			return errors.New("bad Recovery block range")
		}

		pos := partitionStart + cursor*512
		cursor += span

		if kind == 0 || kind == 2 {
			continue
		}

		posIn := int64(big.Uint64(runs[24:]))
		count := int64(big.Uint64(runs[32:]))

		if posIn < 0 || count <= 0 || count > 64<<20 || posIn > length-base-count || span*512 > 64<<20 {
			return errors.New("invalid Recovery run size")
		}

		data, err := readAt(file, start+base+posIn, count)
		if err != nil {
			return err
		}

		plain, err := decompress(data, kind, span*512)
		if err != nil || int64(len(plain)) != span*512 {
			return fmt.Errorf("invalid Recovery run at %d, encoding %x (%v)", pos, kind, err)
		}

		_, err = disk.WriteAt(plain, pos)
		if err != nil {
			return err
		}
	}

	length, err = alignVolume(disk, sectors*512)
	if err != nil {
		return err
	}

	err = installJob(disk, script)
	if err != nil {
		return err
	}

	err = checkHeaders(disk, length)
	if err != nil {
		return err
	}

	err = partition(disk, "Mago Recovery", hfsType, host.UUID(), length/512, length+2*partitionStart)
	if err != nil {
		return err
	}

	return disk.Sync()
}

func sameVolume(first, second []byte) bool {
	return bytes.Equal(first[:4], second[:4]) && bytes.Equal(first[40:48], second[40:48])
}

func checkHeaders(disk *os.File, length int64) error {
	head, err := readAt(disk, partitionStart+1024, 512)
	if err != nil {
		return err
	}

	tail, err := readAt(disk, partitionStart+length-1024, 512)
	if err != nil {
		return err
	}

	if !sameVolume(head, tail) || int64(big.Uint32(head[40:]))*int64(big.Uint32(head[44:])) != length {
		return errors.New("HFS backup read-back failed")
	}

	return nil
}

// Some recovery partitions include a partial block after the allocation
// area. Move the alternate header only in the private, bounded working copy.
func alignVolume(disk *os.File, size int64) (int64, error) {
	head, err := readAt(disk, partitionStart+1024, 512)
	if err != nil {
		return 0, err
	}

	unit := int64(big.Uint32(head[40:]))
	total := int64(big.Uint32(head[44:]))

	length := unit * total
	tail := size - length
	sig := string(head[:4])

	if (sig != "H+\x00\x04" && sig != "HX\x00\x05") || unit < 512 || unit > 1<<20 || unit&(unit-1) != 0 || length < 4096 || length > 16*gib || tail < 0 || tail >= unit {
		return 0, errors.New("invalid HFS allocation geometry")
	}

	region, err := readAt(disk, partitionStart+length-1024, 1024+tail)
	if err != nil {
		return 0, err
	}

	if tail == 0 && sameVolume(head, region) {
		return length, nil
	}

	first := total - max(1, 1024/unit)

	if big.Uint64(head[112:]) < uint64((total+7)/8) {
		return 0, errors.New("short HFS bitmap")
	}

	for index := first; index < total; index++ {
		pos := index / 8
		reserved := false

		for ext := head[128:192]; len(ext) > 0; ext = ext[8:] {
			begin := int64(big.Uint32(ext))
			count := int64(big.Uint32(ext[4:]))

			if begin < 1 || count < 1 || begin+count > first {
				break
			}

			if pos < count*unit {
				bit, err := readAt(disk, partitionStart+begin*unit+pos, 1)
				if err != nil {
					return 0, err
				}

				reserved = bit[0]&(128>>(index%8)) != 0

				break
			}

			pos -= count * unit
		}

		if !reserved {
			return 0, errors.New("HFS backup blocks are not reserved")
		}
	}

	final := region[tail:]

	switch {
	case sameVolume(head, final):
		if !allZero(region[:512]) && !bytes.Equal(region[:512], final[:512]) || tail > 512 && !allZero(region[512:tail]) {
			return 0, errors.New("conflicting HFS backup")
		}
	case sameVolume(head, region) && allZero(region[1024:]):
		final = region[:1024]
	case allZero(region) && big.Uint32(head[4:])&0x900 == 0x100:
		copy(final, head)
	default:
		return 0, errors.New("unrecognized HFS trailer")
	}

	_, err = disk.WriteAt(final, partitionStart+length-1024)
	if err != nil {
		return 0, err
	}

	err = disk.Truncate(partitionStart + length)
	if err != nil {
		return 0, err
	}

	return length, checkHeaders(disk, length)
}

func allZero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}

	return true
}
