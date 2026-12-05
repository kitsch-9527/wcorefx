//go:build windows

// Package dns reads the cache of the resolver of Windows.
package dns

import (
	"fmt"
	"net"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"golang.org/x/sys/windows"
)

// DNSEntry is an entry of the cache of the resolver.
type DNSEntry struct {
	Name string
	Data net.IP
	Type uint16
	TTL  uint32
}

// Cache returns the entries of the cache of the resolver.
func Cache() ([]DNSEntry, error) {
	var table unsafe.Pointer
	if err := winapi.DnsGetCacheDataTable(&table); err != nil {
		return nil, fmt.Errorf("query the DNS cache: %w", err)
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
			dataPtr := unsafe.Add(unsafe.Pointer(rec), unsafe.Sizeof(dnsRecord{}))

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
