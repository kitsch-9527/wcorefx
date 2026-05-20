//go:build windows

package winapi

// dnsapi.dll procedures.
var (
	ProcDnsGetCacheDataTable = NewProc("dnsapi.dll", "DnsGetCacheDataTable", ConvErrnoReturn)
)
