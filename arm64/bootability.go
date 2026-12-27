package arm64

import (
	"archive/zip"
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/coalaura/mago/internal/host"
	"github.com/coalaura/mago/internal/ui"
)

// Only two ranges of the 26C91 IPSW are needed. Pin the directory as well
// as the members because permissions and symlink types live in the directory.
const (
	bootStart          = 23_925_104_233
	bootEnd            = 23_927_524_090
	bootSHA            = "6ac78fe15b5db15adb5504ea7c7a464a74ce58bc4c65abad78e43e61c8db5d0d"
	bootDirectoryStart = 25_731_292_702
	bootDirectorySHA   = "ab7b8a5a582f0a4798c8aed7e4ec9faecb761390878a569e014615b4f9faffe1"
	bootLimit          = 8 << 20
	bootTrustCache     = "Bootability.trustcache"

	cpioHeaderSize  = 76 // Fixed-width octal fields in an ODC header.
	cpioTrailer     = "TRAILER!!!"
	cpioTrailerSize = cpioHeaderSize + len(cpioTrailer) + 1
)

type bootArchive struct {
	members, directory []byte
}

// archive/zip uses absolute offsets, including for the ZIP64 locator.
// Never let a member cause another network read.
func (archive bootArchive) ReadAt(data []byte, offset int64) (int, error) {
	switch {
	case offset >= bootDirectoryStart:
		return bytes.NewReader(archive.directory).ReadAt(data, offset-bootDirectoryStart)
	case offset >= bootStart && offset < bootEnd:
		return bytes.NewReader(archive.members).ReadAt(data, offset-bootStart)
	default:
		return 0, errors.New("outside pinned bootability ranges")
	}
}

func (session *restoreSession) serveBootability(port uint16, name string) error {
	data, err := session.bootability()
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}

	ui.Debug("VMApple | queued %s (%d raw CPIO bytes, port=%d)", name, len(data), port)
	session.addService(&restoreMux{replyPort: port, bundle: name, outgoing: data})

	return nil
}

func (session *restoreSession) bootability() ([]byte, error) {
	var file *os.File

	if session.media.source != "apple" {
		var err error

		file, err = os.Open(session.media.source)
		if err != nil {
			return nil, err
		}

		defer file.Close()
	}

	members, err := session.bootRange(file, bootStart, bootEnd, bootSHA)
	if err != nil {
		return nil, err
	}

	directory, err := session.bootRange(file, bootDirectoryStart, ipswSize, bootDirectorySHA)
	if err != nil {
		return nil, err
	}

	archive := bootArchive{members: members, directory: directory}

	reader, err := zip.NewReader(archive, ipswSize)
	if err != nil {
		return nil, err
	}

	return bootCPIO(reader)
}

func (session *restoreSession) bootRange(file *os.File, start, end int64, expected string) ([]byte, error) {
	var data []byte

	if file == nil {
		// Each pinned range fits in one fetch. Keep its validated buffer for ZIP reads.
		extent := appleExtent{
			ctx:     session.ctx,
			client:  session.downloadClient(),
			offset:  start,
			end:     end,
			retries: 2,
		}

		err := extent.fill()
		if err != nil {
			return nil, err
		}

		data = extent.unread
	} else {
		data = make([]byte, end-start)

		_, err := io.ReadFull(io.NewSectionReader(file, start, end-start), data)
		if err != nil {
			return nil, err
		}
	}

	if host.Digest(data) != expected {
		return nil, fmt.Errorf("%s bootability SHA-256 mismatch at %d", IPSWBuild, start)
	}

	return data, nil
}

// Protocol 15 expects old portable ASCII CPIO directly on DataPort. There
// is no plist length, per-record padding or FileDataDone. ZIP has no inode
// numbers, so assign distinct ones and use root ownership for every record.
func bootCPIO(archive *zip.Reader) ([]byte, error) {
	var output bytes.Buffer

	seen := make(map[string]bool, len(archive.File))

	// Either request can refer to the unversioned bundle on 26C91.
	for _, file := range archive.File {
		root, relative, _ := strings.Cut(file.Name, "/")
		if root != "BootabilityBundle" && root != "BootabilityBundleV2" {
			continue
		}

		name, ok := strings.CutPrefix(relative, "Restore/Bootability/")

		if relative == "Restore/Firmware/Bootability.dmg.trustcache" {
			name = bootTrustCache
		} else if !ok || name == "" {
			continue
		}

		name = strings.TrimSuffix(name, "/")
		if !fs.ValidPath(name) || name == "." || name == cpioTrailer || strings.ContainsAny(name, "\\\x00") || seen[name] {
			return nil, fmt.Errorf("invalid bootability path %.120q", name)
		}

		seen[name] = true

		err := writeBootMember(&output, file, name, len(seen))
		if err != nil {
			return nil, err
		}
	}

	if !seen[bootTrustCache] || len(seen) < 2 {
		return nil, errors.New("incomplete bootability bundle")
	}

	writeCPIOHeader(&output, cpioTrailer, 0, 0, 0, 0)

	return output.Bytes(), nil
}

func writeBootMember(output *bytes.Buffer, file *zip.File, name string, inode int) error {
	mode := file.Mode()
	unixMode := uint32(mode.Perm())
	size := file.UncompressedSize64

	switch mode.Type() {
	case fs.ModeDir:
		if size != 0 {
			return errors.New("nonempty directory record")
		}

		unixMode |= 0o040000
	case fs.ModeSymlink:
		unixMode |= 0o120000
	case 0:
		unixMode |= 0o100000
	default:
		return errors.New("unsupported bootability member")
	}

	// ODC gives the timestamp 11 octal digits and the inode 6.
	modified := file.Modified.Unix()
	if modified < 0 || modified >= 1<<33 || inode >= 1<<18 || len(name) > 4096 {
		return errors.New("invalid bootability metadata")
	}

	overhead := cpioHeaderSize + len(name) + 1 + cpioTrailerSize
	if size > bootLimit || output.Len()+overhead+int(size) > bootLimit {
		return errors.New("bootability bundle exceeds size limit")
	}

	writeCPIOHeader(output, name, inode, unixMode, modified, size)
	start := output.Len()

	reader, err := file.Open()
	if err != nil {
		return err
	}

	count, err := io.Copy(output, io.LimitReader(reader, int64(size)+1))
	reader.Close()

	if err != nil {
		return fmt.Errorf("reading %s: %w", name, err)
	}

	if uint64(count) != size {
		return io.ErrUnexpectedEOF
	}

	if mode.Type() == fs.ModeSymlink {
		target := string(output.Bytes()[start:])
		if target == "" || path.IsAbs(target) || strings.ContainsAny(target, "\\\x00") || !fs.ValidPath(path.Join(path.Dir(name), target)) {
			return errors.New("invalid bootability symlink")
		}
	}

	return nil
}

func writeCPIOHeader(output *bytes.Buffer, name string, inode int, mode uint32, modified int64, size uint64) {
	fmt.Fprintf(output, "070707%06o%06o%06o%06o%06o%06o%06o%011o%06o%011o%s\x00", 0, inode, mode, 0, 0, 1, 0, modified, len(name)+1, size, name)
}
