//go:build windows

package winapi

// wtsapi32.dll procedures.
var (
	ProcWTSQuerySessionInformationW = NewProc("wtsapi32.dll", "WTSQuerySessionInformationW")
)
