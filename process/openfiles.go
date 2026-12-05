//go:build windows

package process

import (
	"fmt"
	"strings"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

func getSystemHandleEntries() ([]systemHandleTableEntryEx, error) {
	bufSize := 64 * 1024
	buf := make([]byte, bufSize)

	for tries := 0; tries < 3; tries++ {
		var returnLen uint32
		_, err := winapi.ProcNtQuerySystemInformation.CallRet(
			systemExtendedHandleInformation,
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(bufSize),
			uintptr(unsafe.Pointer(&returnLen)),
		)
		if err == nil {
			info := (*systemHandleInformationEx)(unsafe.Pointer(&buf[0]))
			count := info.NumberOfHandles
			if count == 0 {
				return nil, nil
			}
			// Slice the handles array
			entries := unsafe.Slice(&info.Handles[0], count)
			result := make([]systemHandleTableEntryEx, count)
			copy(result, entries)
			return result, nil
		}

		if err == ntStatusBufferTooSmall || err == ntStatusInfoLengthMismatch {
			bufSize = int(returnLen) + 4096
			buf = make([]byte, bufSize)
			continue
		}
		return nil, fmt.Errorf("NtQuerySystemInformation failed: %w", err)
	}
	return nil, fmt.Errorf("failed to query system handle information after retries")
}

func getFinalPathName(h windows.Handle) (string, error) {
	// Try with a reasonable buffer first
	bufSize := uintptr(windows.MAX_PATH + 1)
	buf := make([]uint16, bufSize)

	r1, err := winapi.ProcGetFinalPathNameByHandleW.CallRet(
		uintptr(h),
		uintptr(unsafe.Pointer(&buf[0])),
		bufSize,
		volumeNameDos,
	)
	if err != nil {
		return "", err
	}

	// If buffer was too small, r1 gives required size including null
	if r1 > bufSize {
		bufSize = r1
		buf = make([]uint16, bufSize)
		r1, err = winapi.ProcGetFinalPathNameByHandleW.CallRet(
			uintptr(h),
			uintptr(unsafe.Pointer(&buf[0])),
			bufSize,
			volumeNameDos,
		)
		if err != nil {
			return "", err
		}
	}

	path := windows.UTF16ToString(buf[:r1])
	// Strip \\?\ prefix from DOS device paths
	if strings.HasPrefix(path, "\\\\?\\") {
		if strings.HasPrefix(path, "\\\\?\\UNC\\") {
			path = "\\\\" + path[7:]
		} else {
			path = path[4:]
		}
	}
	return path, nil
}

// OpenFiles returns a list of open files (disk file handles) for the given process.
func OpenFiles(pid uint32) ([]OpenFileStat, error) {
	h, err := windows.OpenProcess(windows.PROCESS_DUP_HANDLE, false, pid)
	if err != nil {
		return nil, fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	entries, err := getSystemHandleEntries()
	if err != nil {
		return nil, err
	}

	var results []OpenFileStat
	for _, entry := range entries {
		if uintptr(entry.UniqueProcessId) != uintptr(pid) {
			continue
		}

		var dupHandle windows.Handle
		err = windows.DuplicateHandle(
			h,
			windows.Handle(entry.HandleValue),
			windows.CurrentProcess(),
			&dupHandle,
			0,
			false,
			windows.DUPLICATE_SAME_ACCESS,
		)
		if err != nil {
			continue
		}

		ft, _ := windows.GetFileType(dupHandle)
		if ft != fileTypeDisk {
			windows.CloseHandle(dupHandle)
			continue
		}

		path, err := getFinalPathName(dupHandle)
		windows.CloseHandle(dupHandle)
		if err != nil {
			continue
		}

		results = append(results, OpenFileStat{
			Path: path,
			FD:   uint64(entry.HandleValue),
		})
	}

	return results, nil
}
