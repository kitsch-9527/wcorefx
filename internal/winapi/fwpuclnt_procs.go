//go:build windows

package winapi

// fwpuclnt.dll procedures.
var (
	ProcFwpmEngineOpen               = NewProc("fwpuclnt.dll", "FwpmEngineOpen0", ConvErrnoReturn)
	ProcFwpmEngineClose              = NewProc("fwpuclnt.dll", "FwpmEngineClose0", ConvErrnoReturn)
	ProcFwpmFreeMemory               = NewProc("fwpuclnt.dll", "FwpmFreeMemory0", ConvErrnoReturn)
	ProcFwpmCalloutCreateEnumHandle  = NewProc("fwpuclnt.dll", "FwpmCalloutCreateEnumHandle0", ConvErrnoReturn)
	ProcFwpmCalloutDestroyEnumHandle = NewProc("fwpuclnt.dll", "FwpmCalloutDestroyEnumHandle0", ConvErrnoReturn)
	ProcFwpmCalloutEnum              = NewProc("fwpuclnt.dll", "FwpmCalloutEnum0", ConvErrnoReturn)
	ProcFwpmCalloutGetByKey          = NewProc("fwpuclnt.dll", "FwpmCalloutGetByKey0", ConvErrnoReturn)
	ProcFwpmFilterCreateEnumHandle   = NewProc("fwpuclnt.dll", "FwpmFilterCreateEnumHandle0", ConvErrnoReturn)
	ProcFwpmFilterDestroyEnumHandle  = NewProc("fwpuclnt.dll", "FwpmFilterDestroyEnumHandle0", ConvErrnoReturn)
	ProcFwpmFilterEnum               = NewProc("fwpuclnt.dll", "FwpmFilterEnum0", ConvErrnoReturn)
	ProcFwpmFilterGetByKey           = NewProc("fwpuclnt.dll", "FwpmFilterGetByKey0", ConvErrnoReturn)
)
