//go:build windows

package winapi

// iphlpapi.dll procedures.
var (
	ProcGetExtendedTcpTable  = NewProc("iphlpapi.dll", "GetExtendedTcpTable", ConvErrnoReturn)
	ProcGetExtendedUdpTable  = NewProc("iphlpapi.dll", "GetExtendedUdpTable", ConvErrnoReturn)
	ProcGetAdaptersAddresses = NewProc("iphlpapi.dll", "GetAdaptersAddresses", ConvErrnoReturn)
	ProcGetIpNetTable2       = NewProc("iphlpapi.dll", "GetIpNetTable2", ConvErrnoReturn)
	ProcGetIpForwardTable2   = NewProc("iphlpapi.dll", "GetIpForwardTable2", ConvErrnoReturn)
	ProcFreeMibTable         = NewProc("iphlpapi.dll", "FreeMibTable", ConvErrnoReturn)
	ProcGetIfEntry2          = NewProc("iphlpapi.dll", "GetIfEntry2", ConvErrnoReturn)
)
