//go:build windows

package winapi

// setupapi.dll procedures.
var (
	ProcSetupDiGetClassDevsW              = NewProc("setupapi.dll", "SetupDiGetClassDevsW", ConvHandleRet)
	ProcSetupDiEnumDeviceInfo             = NewProc("setupapi.dll", "SetupDiEnumDeviceInfo")
	ProcSetupDiDestroyDeviceInfoList      = NewProc("setupapi.dll", "SetupDiDestroyDeviceInfoList")
	ProcSetupDiGetDeviceInstanceIdW       = NewProc("setupapi.dll", "SetupDiGetDeviceInstanceIdW")
	ProcSetupDiGetDeviceRegistryPropertyW = NewProc("setupapi.dll", "SetupDiGetDeviceRegistryPropertyW")
)
