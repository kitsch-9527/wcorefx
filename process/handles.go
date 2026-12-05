//go:build windows

package process

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// HandleEntry holds information about a single handle opened by a process.
type HandleEntry struct {
	HandleID      uint64 `json:"handle_id"`
	ProcessID     uint32 `json:"process_id"`
	TypeName      string `json:"type_name"`
	GrantedAccess uint32 `json:"granted_access"`
}

// Handles returns all open handles for the specified process.
// Uses NtQuerySystemInformation(SystemExtendedHandleInformation) to enumerate
// system-wide handles, then filters by PID. For each handle it attempts to
// query the type name via NtQueryObject. Handles that cannot be duplicated
// are returned with an empty TypeName.
func Handles(pid uint32) ([]HandleEntry, error) {
	h, err := windows.OpenProcess(windows.PROCESS_DUP_HANDLE, false, pid)
	if err != nil {
		return nil, fmt.Errorf("OpenProcess(%d): %w", pid, err)
	}
	defer windows.CloseHandle(h)

	entries, err := getSystemHandleEntries()
	if err != nil {
		return nil, fmt.Errorf("getSystemHandleEntries: %w", err)
	}

	results := make([]HandleEntry, 0, len(entries)/128)
	for _, entry := range entries {
		if uintptr(entry.UniqueProcessId) != uintptr(pid) {
			continue
		}

		he := HandleEntry{
			HandleID:      uint64(entry.HandleValue),
			ProcessID:     pid,
			GrantedAccess: entry.GrantedAccess,
		}

		// Duplicate to query type name
		var dup windows.Handle
		err := windows.DuplicateHandle(
			h,
			windows.Handle(entry.HandleValue),
			windows.CurrentProcess(),
			&dup,
			0,
			false,
			windows.DUPLICATE_SAME_ACCESS,
		)
		if err == nil {
			he.TypeName = queryHandleTypeName(dup)
			windows.CloseHandle(dup)
		}

		results = append(results, he)
	}

	return results, nil
}

// queryHandleTypeName queries the object type name via NtQueryObject.
func queryHandleTypeName(h windows.Handle) string {
	buf, err := ntQueryObject(h, objectTypeInformation, nil)
	if err != nil {
		return ""
	}
	if len(buf) < int(unsafe.Sizeof(publicObjectTypeInformation{})) {
		return ""
	}
	info := (*publicObjectTypeInformation)(unsafe.Pointer(&buf[0]))
	if info.TypeName.Length == 0 || info.TypeName.Buffer == nil {
		return ""
	}
	n := int(info.TypeName.Length) / 2
	// Safety: ensure Buffer points within our allocated buffer
	off := uintptr(unsafe.Pointer(info.TypeName.Buffer)) - uintptr(unsafe.Pointer(&buf[0]))
	if off >= uintptr(len(buf)) {
		return ""
	}
	maxSafe := (len(buf) - int(off)) / 2
	if n > maxSafe {
		n = maxSafe
	}
	return windows.UTF16ToString(unsafe.Slice(info.TypeName.Buffer, n))
}
