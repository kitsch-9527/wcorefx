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
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

// Info represents parsed metadata from a Windows Shell Link (.lnk) file.
type Info struct {
	TargetPath   string           `json:"target_path"`
	Arguments    string           `json:"arguments,omitempty"`
	WorkingDir   string           `json:"working_dir,omitempty"`
	MachineID    string           `json:"machine_id,omitempty"`
	VolumeSerial uint32           `json:"volume_serial,omitempty"`
	CreationTime windows.Filetime `json:"creation_time,omitempty"`
	AccessedTime windows.Filetime `json:"accessed_time,omitempty"`
	ModifiedTime windows.Filetime `json:"modified_time,omitempty"`
	IconIndex    int32            `json:"icon_index,omitempty"`
	WindowStyle  int32            `json:"window_style,omitempty"`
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
		CreationTime: hdr.CreationTime,
		AccessedTime: hdr.AccessedTime,
		ModifiedTime: hdr.ModifiedTime,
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

// parseLinkInfo parses the LinkInfo structure and populates the Info fields.
func parseLinkInfo(r *bytes.Reader, info *Info) error {
	linkInfoStart, err := r.Seek(0, io.SeekCurrent)
	if err != nil {
		return err
	}

	var linkInfoSize uint32
	if err := binary.Read(r, binary.LittleEndian, &linkInfoSize); err != nil {
		return fmt.Errorf("read LinkInfo size: %w", err)
	}
	if linkInfoSize < 0x1C {
		return fmt.Errorf("LinkInfo too small: %d", linkInfoSize)
	}

	var linkInfoHeaderSize uint32
	if err := binary.Read(r, binary.LittleEndian, &linkInfoHeaderSize); err != nil {
		return fmt.Errorf("read LinkInfo header size: %w", err)
	}

	var linkInfoFlags uint32
	if err := binary.Read(r, binary.LittleEndian, &linkInfoFlags); err != nil {
		return fmt.Errorf("read LinkInfo flags: %w", err)
	}

	var volumeIDOffset uint32
	if err := binary.Read(r, binary.LittleEndian, &volumeIDOffset); err != nil {
		return fmt.Errorf("read VolumeID offset: %w", err)
	}

	var localBasePathOffset uint32
	if err := binary.Read(r, binary.LittleEndian, &localBasePathOffset); err != nil {
		return fmt.Errorf("read LocalBasePath offset: %w", err)
	}

	var commonNetRelLinkOffset uint32
	if err := binary.Read(r, binary.LittleEndian, &commonNetRelLinkOffset); err != nil {
		return fmt.Errorf("read CommonNetworkRelativeLink offset: %w", err)
	}

	var commonPathSuffixOffset uint32
	if err := binary.Read(r, binary.LittleEndian, &commonPathSuffixOffset); err != nil {
		return fmt.Errorf("read CommonPathSuffix offset: %w", err)
	}

	// v4 LinkInfo header (linkInfoHeaderSize > 0x1C) has additional Unicode offsets
	var localBasePathOffsetUnicode uint32
	var commonPathSuffixOffsetUnicode uint32
	if linkInfoHeaderSize > 0x1C {
		if err := binary.Read(r, binary.LittleEndian, &localBasePathOffsetUnicode); err != nil {
			return fmt.Errorf("read LocalBasePathOffsetUnicode: %w", err)
		}
		if err := binary.Read(r, binary.LittleEndian, &commonPathSuffixOffsetUnicode); err != nil {
			return fmt.Errorf("read CommonPathSuffixOffsetUnicode: %w", err)
		}
		// Skip any remaining LinkInfo header bytes beyond the extended fields
		if linkInfoHeaderSize > 0x24 {
			if _, err := r.Seek(linkInfoStart+int64(linkInfoHeaderSize), io.SeekStart); err != nil {
				return err
			}
		}
	}

	// VolumeIDAndLocalBasePath flag (bit 0) indicates VolumeID, LocalBasePath,
	// and CommonPathSuffix fields are present and valid.
	if linkInfoFlags&0x01 != 0 {
		// Read VolumeID to extract VolumeSerialNumber
		if volumeIDOffset > 0 {
			if _, err := r.Seek(linkInfoStart+int64(volumeIDOffset), io.SeekStart); err != nil {
				return err
			}
			var volumeIDSize uint32
			if err := binary.Read(r, binary.LittleEndian, &volumeIDSize); err != nil {
				return fmt.Errorf("read VolumeID size: %w", err)
			}
			if volumeIDSize >= 12 {
				var driveType uint32
				if err := binary.Read(r, binary.LittleEndian, &driveType); err != nil {
					return fmt.Errorf("read DriveType: %w", err)
				}
				var volumeSerial uint32
				if err := binary.Read(r, binary.LittleEndian, &volumeSerial); err != nil {
					return fmt.Errorf("read VolumeSerialNumber: %w", err)
				}
				info.VolumeSerial = volumeSerial
			}
		}

		// Read LocalBasePath string
		if localBasePathOffset > 0 {
			if _, err := r.Seek(linkInfoStart+int64(localBasePathOffset), io.SeekStart); err != nil {
				return err
			}
			if s, err := readNullTerminatedUTF16(r); err == nil && s != "" {
				info.TargetPath = s
			}
		}

		// Try LocalBasePathUnicode (v4+) if ANSI path was empty
		if info.TargetPath == "" && localBasePathOffsetUnicode > 0 {
			if _, err := r.Seek(linkInfoStart+int64(localBasePathOffsetUnicode), io.SeekStart); err != nil {
				return err
			}
			if s, err := readNullTerminatedUTF16(r); err == nil && s != "" {
				info.TargetPath = s
			}
		}

		// If LocalBasePath was not available, try CommonPathSuffix (ANSI)
		if info.TargetPath == "" && commonPathSuffixOffset > 0 {
			if _, err := r.Seek(linkInfoStart+int64(commonPathSuffixOffset), io.SeekStart); err != nil {
				return err
			}
			if s, err := readNullTerminatedUTF16(r); err == nil && s != "" {
				info.TargetPath = s
			}
		}

		// Try CommonPathSuffixUnicode (v4+) as final fallback
		if info.TargetPath == "" && commonPathSuffixOffsetUnicode > 0 {
			if _, err := r.Seek(linkInfoStart+int64(commonPathSuffixOffsetUnicode), io.SeekStart); err != nil {
				return err
			}
			if s, err := readNullTerminatedUTF16(r); err == nil && s != "" {
				info.TargetPath = s
			}
		}
	}

	// CommonNetworkRelativeLink flag (bit 1) indicates the
	// CommonNetworkRelativeLink field is present and valid.
	if linkInfoFlags&0x02 != 0 {
		// Read MachineID from CommonNetworkRelativeLink
		if commonNetRelLinkOffset > 0 {
			if _, err := r.Seek(linkInfoStart+int64(commonNetRelLinkOffset), io.SeekStart); err != nil {
				return err
			}
			if s, err := readCommonNetworkRelativeLink(r); err == nil && s != "" {
				info.MachineID = s
			}
		}
	}

	// Position the reader after the entire LinkInfo structure
	if _, err := r.Seek(linkInfoStart+int64(linkInfoSize), io.SeekStart); err != nil {
		return err
	}
	return nil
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
		if _, err := readCountedString(r); err != nil {
			return err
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
