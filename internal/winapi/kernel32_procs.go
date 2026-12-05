//go:build windows

package winapi

// kernel32.dll procedures.
var (
	ProcIsWow64Process = NewProc("kernel32.dll", "IsWow64Process")
)
