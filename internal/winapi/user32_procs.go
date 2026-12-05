//go:build windows

package winapi

// user32.dll procedures.
var (
	ProcGetWindowTextW       = NewProc("user32.dll", "GetWindowTextW")
	ProcGetWindowTextLengthW = NewProc("user32.dll", "GetWindowTextLengthW")
	ProcPrivateExtractIconsW = NewProc("user32.dll", "PrivateExtractIconsW")
	ProcGetIconInfo          = NewProc("user32.dll", "GetIconInfo")
	ProcDestroyIcon          = NewProc("user32.dll", "DestroyIcon")
)
