//go:build windows

package dns

// dnsRecord mirrors the Win32 DNS_RECORDW structure of a 64-bit process.
type dnsRecord struct {
	pNext      *dnsRecord
	pName      *uint16
	DataType   uint16
	DataLength uint16
	_          [4]byte
	dwTtl      uint32
	_          [4]byte
}

// dnsCacheEntry is an entry of the cache table, a structure that Windows
// does not document.
type dnsCacheEntry struct {
	_       [8]byte
	Name    *uint16
	_       [8]byte
	Entries *dnsRecord
}

// dnsCacheTable is the head of the cache table, a structure that Windows
// does not document.
type dnsCacheTable struct {
	Version uint32
	Count   uint32
	Entries *dnsCacheEntry
}
