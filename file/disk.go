//go:build windows

package file

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const ioctlDiskPerformance = 0x70020

type diskPerformance struct {
	BytesRead           int64
	BytesWritten        int64
	ReadTime            int64
	WriteTime           int64
	IdleTime            int64
	ReadCount           uint32
	WriteCount          uint32
	QueueDepth          uint32
	SplitCount          uint32
	QueryTime           int64
	StorageDeviceNumber uint32
	StorageManagerName  [8]uint16
}

// DiskIOCounters holds disk I/O performance counters.
type DiskIOCounters struct {
	ReadBytes  uint64
	WriteBytes uint64
	ReadCount  uint64
	WriteCount uint64
	ReadTime   uint64 // ms
	WriteTime  uint64 // ms
}

// GetDiskIOCounters returns disk I/O counters for the specified drive (e.g. "C:").
func GetDiskIOCounters(drive string) (*DiskIOCounters, error) {
	path := `\\.\` + drive[:1] + `:`
	handle, err := windows.CreateFile(
		windows.StringToUTF16Ptr(path),
		windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil,
		windows.OPEN_EXISTING,
		0,
		0,
	)
	if err != nil {
		return nil, fmt.Errorf("CreateFile(%s) failed: %w", path, err)
	}
	defer windows.CloseHandle(handle)

	var perf diskPerformance
	var bytesReturned uint32
	err = windows.DeviceIoControl(
		handle,
		ioctlDiskPerformance,
		nil,
		0,
		(*byte)(unsafe.Pointer(&perf)),
		uint32(unsafe.Sizeof(perf)),
		&bytesReturned,
		nil,
	)
	if err != nil {
		return nil, fmt.Errorf("DeviceIoControl(IOCTL_DISK_PERFORMANCE) failed: %w", err)
	}

	return &DiskIOCounters{
		ReadBytes:  uint64(perf.BytesRead),
		WriteBytes: uint64(perf.BytesWritten),
		ReadCount:  uint64(perf.ReadCount),
		WriteCount: uint64(perf.WriteCount),
		ReadTime:   uint64(perf.ReadTime / 10000), // 100ns units to ms
		WriteTime:  uint64(perf.WriteTime / 10000),
	}, nil
}
