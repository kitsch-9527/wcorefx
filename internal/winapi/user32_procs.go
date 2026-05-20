//go:build windows

package winapi

// user32.dll procedures.
var (
	ProcEnumWindows     = NewProc("user32.dll", "EnumWindows")
	ProcGetWindowTextW  = NewProc("user32.dll", "GetWindowTextW")
	ProcGetClassNameW   = NewProc("user32.dll", "GetClassNameW")
	ProcIsWindowVisible = NewProc("user32.dll", "IsWindowVisible")
	ProcExitWindowsEx   = NewProc("user32.dll", "ExitWindowsEx")
)
