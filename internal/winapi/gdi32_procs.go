//go:build windows

package winapi

// gdi32.dll procedures.
var (
	ProcGetDIBits          = NewProc("gdi32.dll", "GetDIBits")
	ProcCreateCompatibleDC = NewProc("gdi32.dll", "CreateCompatibleDC", ConvWin32)
	ProcDeleteDC           = NewProc("gdi32.dll", "DeleteDC")
	ProcGetObjectW         = NewProc("gdi32.dll", "GetObjectW")
)
