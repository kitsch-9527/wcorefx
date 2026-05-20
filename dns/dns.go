//go:build windows

// Package dns 提供 Windows DNS 缓存信息查询功能。
package dns

import (
	"fmt"
	"net"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

// DNSEntry 表示 DNS 缓存条目。
type DNSEntry struct {
	Name string
	Data net.IP
	Type uint16
	TTL  uint32
}

// Cache 返回当前 DNS 缓存内容。
func Cache() ([]DNSEntry, error) {
	var table unsafe.Pointer
	_, err := winapi.ProcDnsGetCacheDataTable.CallRet(uintptr(unsafe.Pointer(&table)))
	if err != nil {
		return nil, fmt.Errorf("DnsGetCacheDataTable failed: %w", err)
	}
	if table == nil {
		return nil, nil
	}

	cacheTable := (*dnsCacheTable)(table)

	entries := make([]DNSEntry, 0, cacheTable.Count)
	for i := uint32(0); i < cacheTable.Count; i++ {
		entry := unsafe.Slice(cacheTable.Entries, cacheTable.Count)[i]
		name := windows.UTF16PtrToString(entry.Name)

		rec := entry.Entries
		for rec != nil {
			data := net.IP(nil)
			dataPtr := unsafe.Pointer(uintptr(unsafe.Pointer(rec)) + unsafe.Sizeof(dnsRecord{}))

			switch {
			case rec.DataType == 1 && rec.DataLength >= 4:
				ipData := (*[4]byte)(dataPtr)
				data = net.IP(ipData[:])
			case rec.DataType == 28 && rec.DataLength >= 16:
				ipData := (*[16]byte)(dataPtr)
				data = net.IP(ipData[:])
			}

			entries = append(entries, DNSEntry{
				Name: name,
				Data: data,
				Type: rec.DataType,
				TTL:  rec.dwTtl,
			})

			rec = rec.pNext
		}
	}

	return entries, nil
}
