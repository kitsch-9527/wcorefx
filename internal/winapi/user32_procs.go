//go:build windows

package winapi

// user32.dll procedures.
var (
	ProcPrivateExtractIconsW = NewProc("user32.dll", "PrivateExtractIconsW")
	ProcGetIconInfo          = NewProc("user32.dll", "GetIconInfo")
	ProcDestroyIcon          = NewProc("user32.dll", "DestroyIcon")
)
