//go:build windows

package winapi

// pdh.dll procedures.
var (
	ProcPdhOpenQuery                = NewProc("pdh.dll", "PdhOpenQueryW", ConvErrnoReturn)
	ProcPdhAddEnglishCounter        = NewProc("pdh.dll", "PdhAddEnglishCounterW", ConvErrnoReturn)
	ProcPdhCollectQueryData         = NewProc("pdh.dll", "PdhCollectQueryData", ConvErrnoReturn)
	ProcPdhGetFormattedCounterValue = NewProc("pdh.dll", "PdhGetFormattedCounterValue", ConvErrnoReturn)
	ProcPdhCloseQuery               = NewProc("pdh.dll", "PdhCloseQuery", ConvErrnoReturn)
)
