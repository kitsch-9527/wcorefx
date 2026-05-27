//go:build (windows && amd64) || (windows && arm64)

package directsys

// Syscall numbers resolved from ntdll stubs at init.
// Only used by direct-assembly syscalls (NtOpenProcess, NtClose).
// Multi-arg syscalls go through ntdll function pointers in directsys.go.
var (
	ntOpenProcessCallno uintptr
	ntCloseCallno       uintptr
)
