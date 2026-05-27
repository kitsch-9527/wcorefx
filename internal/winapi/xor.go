//go:build windows

package winapi

// xorStr decrypts a XOR-encrypted byte slice with a fixed key.
// This prevents AV static analysis from matching API name strings in .rdata.
func xorStr(data []byte) string {
	key := byte(0xAB)
	buf := make([]byte, len(data))
	for i := range data {
		buf[i] = data[i] ^ key
	}
	return string(buf)
}
