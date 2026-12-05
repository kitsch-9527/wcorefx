//go:build windows

// Package lnk parses Windows Shell Link (.lnk) binary files (MS-SHLLINK format).
// It extracts target path, arguments, working directory, volume serial, timestamps,
// and other metadata stored in shortcut files.
package lnk

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
	"unicode/utf16"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

// Info represents parsed metadata from a Windows Shell Link (.lnk) file.
type Info struct {
	TargetPath   string    `json:"target_path"`
	Arguments    string    `json:"arguments,omitempty"`
	WorkingDir   string    `json:"working_dir,omitempty"`
	MachineID    string    `json:"machine_id,omitempty"`
	VolumeSerial uint32    `json:"volume_serial,omitempty"`
	CreationTime time.Time `json:"creation_time,omitempty"`
	AccessedTime time.Time `json:"accessed_time,omitempty"`
	ModifiedTime time.Time `json:"modified_time,omitempty"`
	IconIndex    int32     `json:"icon_index,omitempty"`
	WindowStyle  int32     `json:"window_style,omitempty"`
}

// linkCLSID is the required class identifier for Shell Link files:
// {00021401-0000-0000-C000-000000000046}.
var linkCLSID = [16]byte{
	0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
}

// shellLinkHeader represents the fixed-size 76-byte header of a .lnk file.
type shellLinkHeader struct {
	HeaderSize     uint32
	LinkCLSID      [16]byte
	LinkFlags      uint32
	FileAttributes uint32
	CreationTime   windows.Filetime
	AccessedTime   windows.Filetime
	ModifiedTime   windows.Filetime
	FileSize       uint32
	IconIndex      int32
	ShowCommand    int32
	HotKey         uint16
	Reserved1      uint16
	Reserved2      uint32
	Reserved3      uint32
}

// Link flag constants (from MS-SHLLINK).
const (
	flagHasLinkTargetIDList = 0x01
	flagHasLinkInfo         = 0x02
	flagHasName             = 0x04
	flagHasRelativePath     = 0x08
	flagHasWorkingDir       = 0x10
	flagHasArguments        = 0x20
	flagHasIconLocation     = 0x40
)

// Parse reads and parses a single .lnk file, extracting Shell Link metadata.
func Parse(path string) (*Info, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read lnk file: %w", err)
	}
	return parse(data)
}

// parse reads the content of a Shell Link file.
func parse(data []byte) (*Info, error) {
	if len(data) < 76 {
		return nil, fmt.Errorf("file too small for LNK header: %d bytes", len(data))
	}

	r := bytes.NewReader(data)

	var hdr shellLinkHeader
	if err := binary.Read(r, binary.LittleEndian, &hdr); err != nil {
		return nil, fmt.Errorf("read header: %w", err)
	}

	if hdr.HeaderSize < 76 {
		return nil, fmt.Errorf("invalid header size: %d", hdr.HeaderSize)
	}

	if hdr.LinkCLSID != linkCLSID {
		return nil, fmt.Errorf("invalid CLSID: not a Shell Link file")
	}

	info := &Info{
		CreationTime: winapi.FiletimeToTime(hdr.CreationTime),
		AccessedTime: winapi.FiletimeToTime(hdr.AccessedTime),
		ModifiedTime: winapi.FiletimeToTime(hdr.ModifiedTime),
		IconIndex:    hdr.IconIndex,
		WindowStyle:  hdr.ShowCommand,
	}

	// 1. Skip LinkTargetIDList if present (flag 0x01)
	if hdr.LinkFlags&flagHasLinkTargetIDList != 0 {
		if err := skipLinkTargetIDList(r); err != nil {
			return nil, fmt.Errorf("skip LinkTargetIDList: %w", err)
		}
	}

	// 2. Parse LinkInfo if present (flag 0x02)
	if hdr.LinkFlags&flagHasLinkInfo != 0 {
		if err := parseLinkInfo(r, info); err != nil {
			return nil, fmt.Errorf("parse LinkInfo: %w", err)
		}
	}

	// 3. Read string data entries after LinkInfo
	if hdr.LinkFlags&(flagHasName|flagHasRelativePath|flagHasWorkingDir|flagHasArguments|flagHasIconLocation) != 0 {
		if err := readStringData(r, hdr.LinkFlags, info); err != nil {
			return nil, fmt.Errorf("read string data: %w", err)
		}
	}

	return info, nil
}

// ParseDir reads all .lnk files in a given directory and returns their parsed
// metadata. Files that cannot be parsed are silently skipped.
func ParseDir(dir string) ([]Info, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read directory: %w", err)
	}

	var results []Info
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if filepath.Ext(entry.Name()) != ".lnk" {
			continue
		}
		fullPath := filepath.Join(dir, entry.Name())
		info, err := Parse(fullPath)
		if err != nil {
			// Skip unparseable entries gracefully
			continue
		}
		if info != nil {
			results = append(results, *info)
		}
	}

	return results, nil
}

// skipLinkTargetIDList reads and skips the LinkTargetIDList structure.
func skipLinkTargetIDList(r *bytes.Reader) error {
	var idListSize uint16
	if err := binary.Read(r, binary.LittleEndian, &idListSize); err != nil {
		return fmt.Errorf("read IDList size: %w", err)
	}
	if idListSize < 2 {
		return nil
	}
	// Seek past the IDList data (size includes the 2-byte size field)
	if _, err := r.Seek(int64(idListSize)-2, io.SeekCurrent); err != nil {
		return fmt.Errorf("seek past IDList: %w", err)
	}
	return nil
}

// linkInfoHeader holds the fields of the LinkInfo structure that say where
// the rest of it lies. The offsets count from the start of the structure.
type linkInfoHeader struct {
	size                    uint32
	headerSize              uint32
	flags                   uint32
	volumeID                uint32
	localBasePath           uint32
	commonNetRelLink        uint32
	commonPathSuffix        uint32
	localBasePathUnicode    uint32
	commonPathSuffixUnicode uint32
}

// readLinkInfoHeader reads the fields of the LinkInfo structure that the
// reader points at.
func readLinkInfoHeader(r *bytes.Reader) (linkInfoHeader, error) {
	var h linkInfoHeader
	fields := []struct {
		name     string
		field    *uint32
		extended bool
	}{
		{"the size", &h.size, false},
		{"the size of the header", &h.headerSize, false},
		{"the flags", &h.flags, false},
		{"the offset of the volume", &h.volumeID, false},
		{"the offset of the local base path", &h.localBasePath, false},
		{"the offset of the network link", &h.commonNetRelLink, false},
		{"the offset of the common path suffix", &h.commonPathSuffix, false},
		{"the offset of the Unicode local base path", &h.localBasePathUnicode, true},
		{"the offset of the Unicode common path suffix", &h.commonPathSuffixUnicode, true},
	}
	for _, f := range fields {
		// The Unicode offsets exist in the header that Windows Vista
		// introduced; an older header ends before them.
		if f.extended && h.headerSize <= 0x1C {
			continue
		}
		if err := binary.Read(r, binary.LittleEndian, f.field); err != nil {
			return linkInfoHeader{}, fmt.Errorf("read %s of the link information: %w", f.name, err)
		}
	}
	if h.size < 0x1C {
		return linkInfoHeader{}, fmt.Errorf("the link information takes %d bytes, and its header at least 28", h.size)
	}
	return h, nil
}

// parseLinkInfo parses the LinkInfo structure and fills the fields of info
// that it records.
func parseLinkInfo(r *bytes.Reader, info *Info) error {
	start, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}
	h, err := readLinkInfoHeader(r)
	if err != nil {
		return err
	}
	// The header can carry fields that this package does not read.
	if _, err := r.Seek(start+int64(h.headerSize), io.SeekStart); err != nil {
		return err
	}

	// The first flag says that the volume and the local base path are
	// present, and the second that the link records a network path.
	if h.flags&0x01 != 0 {
		if serial := h.volumeSerial(r, start); serial != 0 {
			info.VolumeSerial = serial
		}
		if path := h.targetPath(r, start); path != "" {
			info.TargetPath = path
		}
	}
	if h.flags&0x02 != 0 && h.commonNetRelLink > 0 {
		if _, err := r.Seek(start+int64(h.commonNetRelLink), io.SeekStart); err == nil {
			if machine, err := readCommonNetworkRelativeLink(r); err == nil {
				info.MachineID = machine
			}
		}
	}

	// The strings of the structure that follow use the reader again.
	_, err = r.Seek(start+int64(h.size), io.SeekStart)
	return err
}

// volumeSerial returns the serial number of the volume that the link was
// written on, or zero when the structure does not record it.
func (h linkInfoHeader) volumeSerial(r *bytes.Reader, start int64) uint32 {
	if h.volumeID == 0 {
		return 0
	}
	if _, err := r.Seek(start+int64(h.volumeID), io.SeekStart); err != nil {
		return 0
	}
	var size, driveType, serial uint32
	if err := binary.Read(r, binary.LittleEndian, &size); err != nil || size < 12 {
		return 0
	}
	if err := binary.Read(r, binary.LittleEndian, &driveType); err != nil {
		return 0
	}
	if err := binary.Read(r, binary.LittleEndian, &serial); err != nil {
		return 0
	}
	return serial
}

// targetPath returns the path that the structure records, trying the local
// base path first and the common path suffix after it. A link of Windows
// Vista and later records the path in Unicode, and an older one as ANSI,
// which the strings of this structure share.
func (h linkInfoHeader) targetPath(r *bytes.Reader, start int64) string {
	for _, offset := range []uint32{h.localBasePath, h.localBasePathUnicode, h.commonPathSuffix, h.commonPathSuffixUnicode} {
		if offset == 0 {
			continue
		}
		if _, err := r.Seek(start+int64(offset), io.SeekStart); err != nil {
			continue
		}
		if s, err := readNullTerminatedUTF16(r); err == nil && s != "" {
			return s
		}
	}
	return ""
}

// readCommonNetworkRelativeLink parses the CommonNetworkRelativeLink structure
// and returns the NetName (machine name).
func readCommonNetworkRelativeLink(r *bytes.Reader) (string, error) {
	start, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return "", err
	}

	var size uint32
	if err := binary.Read(r, binary.LittleEndian, &size); err != nil {
		return "", fmt.Errorf("read CommonNetworkRelativeLink size: %w", err)
	}

	var flags uint32
	if err := binary.Read(r, binary.LittleEndian, &flags); err != nil {
		return "", fmt.Errorf("read CommonNetworkRelativeLink flags: %w", err)
	}

	var netNameOffset uint32
	if err := binary.Read(r, binary.LittleEndian, &netNameOffset); err != nil {
		return "", fmt.Errorf("read NetName offset: %w", err)
	}

	var deviceNameOffset uint32
	if err := binary.Read(r, binary.LittleEndian, &deviceNameOffset); err != nil {
		return "", fmt.Errorf("read DeviceName offset: %w", err)
	}

	var networkProviderType uint32
	if err := binary.Read(r, binary.LittleEndian, &networkProviderType); err != nil {
		return "", fmt.Errorf("read NetworkProviderType: %w", err)
	}

	if netNameOffset > 0 {
		if _, err := r.Seek(start+int64(netNameOffset), io.SeekStart); err != nil {
			return "", err
		}
		return readNullTerminatedUTF16(r)
	}

	return "", nil
}

// readStringData reads the optional string data entries after LinkInfo.
// The order is fixed: Name, RelativePath, WorkingDir, Arguments, IconLocation.
func readStringData(r *bytes.Reader, flags uint32, info *Info) error {
	if flags&flagHasName != 0 {
		if _, err := readCountedString(r); err != nil {
			return err
		}
	}
	if flags&flagHasRelativePath != 0 {
		relativePath, err := readCountedString(r)
		if err != nil {
			return err
		}
		// A link without LinkInfo records its target only here.
		if info.TargetPath == "" {
			info.TargetPath = relativePath
		}
	}
	if flags&flagHasWorkingDir != 0 {
		s, err := readCountedString(r)
		if err != nil {
			return err
		}
		info.WorkingDir = s
	}
	if flags&flagHasArguments != 0 {
		s, err := readCountedString(r)
		if err != nil {
			return err
		}
		info.Arguments = s
	}
	if flags&flagHasIconLocation != 0 {
		if _, err := readCountedString(r); err != nil {
			return err
		}
	}
	return nil
}

// readCountedString reads a string stored as uint16 character count (including
// null terminator) followed by that many UTF-16LE code units.
func readCountedString(r *bytes.Reader) (string, error) {
	var charCount uint16
	if err := binary.Read(r, binary.LittleEndian, &charCount); err != nil {
		return "", fmt.Errorf("read string char count: %w", err)
	}
	if charCount == 0 {
		return "", nil
	}
	// Sanity limit to prevent absurd allocations from corrupt files
	if charCount > 4096 {
		return "", fmt.Errorf("string char count too large: %d", charCount)
	}
	buf := make([]uint16, charCount)
	if err := binary.Read(r, binary.LittleEndian, &buf); err != nil {
		return "", fmt.Errorf("read string data: %w", err)
	}
	// Trim the null terminator if present (charCount includes it)
	if buf[charCount-1] == 0 {
		buf = buf[:charCount-1]
	}
	return string(utf16.Decode(buf)), nil
}

// readNullTerminatedUTF16 reads a null-terminated UTF-16LE string.
// Returns an empty string (no error) if the next word is already the terminator.
func readNullTerminatedUTF16(r *bytes.Reader) (string, error) {
	// Determine the maximum number of uint16 words we can safely read
	// based on remaining bytes, capped at a sane limit.
	maxWords := r.Len() / 2
	if maxWords > 1024 {
		maxWords = 1024
	}

	chars := make([]uint16, 0, 256)
	for len(chars) < maxWords {
		var ch uint16
		if err := binary.Read(r, binary.LittleEndian, &ch); err != nil {
			return "", fmt.Errorf("read null-terminated string: %w", err)
		}
		if ch == 0 {
			return string(utf16.Decode(chars)), nil
		}
		chars = append(chars, ch)
	}
	// Reached the limit without finding a null terminator
	return "", fmt.Errorf("null-terminated string too long (>%d chars)", maxWords)
}
