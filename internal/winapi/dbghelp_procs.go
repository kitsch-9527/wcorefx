//go:build windows

package winapi

// dbghelp.dll procedures.
var (
	ProcMiniDumpWriteDump = NewProc("dbghelp.dll", "MiniDumpWriteDump")
)
