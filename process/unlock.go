//go:build windows

package process

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

// FileOwnerEntry describes a process holding a handle to a file.
type FileOwnerEntry struct {
	PID         uint32
	ProcessName string
	HandleValue uint64
	GrantAccess uint32
}

const duplicateCloseSource = 0x00000001

// isProtectedPID returns true for system-critical PIDs that should not be touched.
func isProtectedPID(pid uint32) bool {
	return pid == 0 || pid == 4
}

// getProcessNameFromPID returns the executable name for the given PID.
func getProcessNameFromPID(pid uint32) string {
	procs, err := List()
	if err != nil {
		return ""
	}
	for _, p := range procs {
		if p.ProcessID == pid {
			name := windows.UTF16ToString(p.ExeFile[:])
			return name
		}
	}
	return ""
}

// FindFileOwners returns all processes holding an open handle to the given file path.
// Uses NtQuerySystemInformation to enumerate all system handles.
// Requires SeDebugPrivilege for cross-process handle access.
func FindFileOwners(filePath string) ([]FileOwnerEntry, error) {
	targetPath := filepath.Clean(filePath)

	entries, err := getSystemHandleEntries()
	if err != nil {
		return nil, fmt.Errorf("FindFileOwners: %w", err)
	}

	// Cache opened process handles keyed by PID.
	type procCacheEntry struct {
		handle windows.Handle
		ok     bool // false means we failed to open this process
	}
	procCache := make(map[uint32]procCacheEntry)
	defer func() {
		for _, entry := range procCache {
			if entry.ok {
				windows.CloseHandle(entry.handle)
			}
		}
	}()

	var results []FileOwnerEntry

	for _, entry := range entries {
		pid := uint32(entry.UniqueProcessId)

		if isProtectedPID(pid) {
			continue
		}

		// Get or open process handle.
		cached, seen := procCache[pid]
		if !seen {
			h, err := windows.OpenProcess(windows.PROCESS_DUP_HANDLE, false, pid)
			if err != nil {
				procCache[pid] = procCacheEntry{ok: false}
				continue
			}
			cached = procCacheEntry{handle: h, ok: true}
			procCache[pid] = cached
		} else if !cached.ok {
			continue
		}

		// Try to duplicate the handle into our process.
		var dupHandle windows.Handle
		err = windows.DuplicateHandle(
			cached.handle,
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

		// Check if it is a disk file.
		ft, _ := windows.GetFileType(dupHandle)
		if ft != fileTypeDisk {
			windows.CloseHandle(dupHandle)
			continue
		}

		// Resolve path.
		path, err := getFinalPathName(dupHandle)
		windows.CloseHandle(dupHandle)
		if err != nil {
			continue
		}

		// Match path (case-insensitive).
		if !strings.EqualFold(path, targetPath) {
			continue
		}

		procName := getProcessNameFromPID(pid)

		results = append(results, FileOwnerEntry{
			PID:         pid,
			ProcessName: procName,
			HandleValue: uint64(entry.HandleValue),
			GrantAccess: entry.GrantedAccess,
		})
	}

	return results, nil
}

// CloseHandle closes a specific handle in a target process using
// NtDuplicateObject with DUPLICATE_CLOSE_SOURCE (0x00000001).
// WARNING: This can destabilize or crash the target process.
func CloseHandle(pid uint32, handleValue uint64) error {
	if isProtectedPID(pid) {
		return fmt.Errorf("CloseHandle: refusing to touch protected PID %d", pid)
	}

	h, err := windows.OpenProcess(windows.PROCESS_DUP_HANDLE, false, pid)
	if err != nil {
		return fmt.Errorf("CloseHandle: OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	targetHandle, err := ntDuplicateObject(
		h,
		windows.Handle(handleValue),
		windows.CurrentProcess(),
		duplicateCloseSource,
	)
	if err != nil {
		return fmt.Errorf("CloseHandle: NtDuplicateObject failed: %w", err)
	}

	_, err = winapi.ProcNtClose.CallRet(uintptr(targetHandle))
	if err != nil {
		return fmt.Errorf("CloseHandle: NtClose failed: %w", err)
	}

	return nil
}

// ForceCloseFile finds all processes holding the file and closes their handles.
// Returns the number of handles closed.
// WARNING: This can destabilize or crash processes holding the file.
func ForceCloseFile(filePath string) (int, error) {
	owners, err := FindFileOwners(filePath)
	if err != nil {
		return 0, fmt.Errorf("ForceCloseFile: %w", err)
	}

	closed := 0
	for _, owner := range owners {
		err := CloseHandle(owner.PID, owner.HandleValue)
		if err != nil {
			return closed, fmt.Errorf("ForceCloseFile: CloseHandle(PID=%d, Handle=%d) failed: %w",
				owner.PID, owner.HandleValue, err)
		}
		closed++
	}

	return closed, nil
}
