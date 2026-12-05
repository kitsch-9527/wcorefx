//go:build windows

// Package dns reads the cache of the resolver of Windows.
//
// The function that returns the cache and the structures that it holds are
// not documented, so Cache checks what it reads against the sizes that a
// cache can have, and it reports a table of another layout as an error
// rather than returning what the bytes happen to look like.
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

	// The layout of the table is not documented, so the package checks
	// what it reads against the sizes that a cache can have.
	cacheTable := (*dnsCacheTable)(table)
	if cacheTable.Count > maxCacheEntries || (cacheTable.Count > 0 && cacheTable.Entries == nil) {
		return nil, fmt.Errorf("the cache table reports %d entries, which is not a cache that this package reads", cacheTable.Count)
	}

	entries := make([]DNSEntry, 0, cacheTable.Count)
	for i := uint32(0); i < cacheTable.Count; i++ {
		entry := unsafe.Slice(cacheTable.Entries, cacheTable.Count)[i]
		if entry.Name == nil {
			continue
		}
		name := windows.UTF16PtrToString(entry.Name)

		rec := entry.Entries
		for count := 0; rec != nil; count++ {
			if count == maxRecordsPerEntry {
				break
			}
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
				TTL:  rec.dwTTL,
			})

			rec = rec.pNext
		}
	}

	return entries, nil
}
