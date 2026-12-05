//go:build windows

package security

import (
	"encoding/asn1"
	"fmt"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ── CertGetNameString ──────────────────────────────────────────────────

const (
	_CERT_NAME_SIMPLE_DISPLAY_TYPE = 4
	_CERT_NAME_ATTR_TYPE           = 3
	_CERT_NAME_ISSUER_FLAG         = 1
)

// ANSI OID strings for use with CERT_NAME_ATTR_TYPE.
// Despite CertGetNameString being the W variant, it requires ANSI OID
// strings in the typePara parameter.
var (
	_szOID_ORGANIZATION_NAME        = ansiBytes("2.5.4.10")
	_szOID_ORGANIZATIONAL_UNIT_NAME = ansiBytes("2.5.4.11")
)

func ansiBytes(s string) []byte {
	return append([]byte(s), 0)
}

func oidPtr(b []byte) unsafe.Pointer {
	return unsafe.Pointer(&b[0])
}

// getCertName 调用 CertGetNameString 提取证书的特定名称字段。
func getCertName(cert *windows.CertContext, nameType uint32, flags uint32, typePara unsafe.Pointer) string {
	// Query size
	size := windows.CertGetNameString(cert, nameType, flags, typePara, nil, 0)
	if size == 0 {
		return ""
	}
	buf := make([]uint16, size)
	windows.CertGetNameString(cert, nameType, flags, typePara, &buf[0], size)
	return windows.UTF16ToString(buf)
}

// formatSerial 将证书序列号 CryptIntegerBlob 格式化为十六进制字符串。
func formatSerial(blob *windows.CryptIntegerBlob) string {
	if blob == nil || blob.Size == 0 || blob.Data == nil {
		return ""
	}
	bytes := unsafe.Slice(blob.Data, int(blob.Size))
	return fmt.Sprintf("%x", bytes)
}

// ── WinVerifyTrust ─────────────────────────────────────────────────────

// verifyWithWinTrust reports whether WinVerifyTrust accepts the signature of
// the file at path.
func verifyWithWinTrust(path string) (bool, error) {
	filePtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false, fmt.Errorf("encode path: %w", err)
	}

	fileInfo := windows.WinTrustFileInfo{
		Size:     uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})),
		FilePath: filePtr,
	}
	winT := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&fileInfo),
	}
	defer func() {
		// Releasing the state data is cleanup; a failure of the close
		// call says nothing about the verification.
		winT.StateAction = windows.WTD_STATEACTION_CLOSE
		_ = windows.WinVerifyTrustEx(0, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &winT)
	}()

	// WinVerifyTrust reports every result other than success as an error,
	// including an absent or untrusted signature. That is the answer to the
	// question and not a failure of the call.
	return windows.WinVerifyTrustEx(0, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &winT) == nil, nil
}

// ── ASN.1 DER reader helpers ────────────────────────────────────────────

// readDER reads a single DER element and returns (tag, content, rest).
func readDER(data []byte) (tag byte, content []byte, rest []byte, err error) {
	if len(data) < 2 {
		return 0, nil, data, fmt.Errorf("truncated element")
	}
	tag = data[0]
	length, n := derLength(data[1:])
	if n < 0 {
		return 0, nil, data, fmt.Errorf("bad DER length")
	}
	off := 1 + n
	if off+length > len(data) {
		return 0, nil, data, fmt.Errorf("truncated content")
	}
	return tag, data[off : off+length], data[off+length:], nil
}

// derLength reads a DER length field and returns (length, bytesConsumed).
func derLength(data []byte) (int, int) {
	if len(data) == 0 {
		return 0, -1
	}
	b := data[0]
	if b&0x80 == 0 {
		return int(b), 1
	}
	n := int(b & 0x7f)
	if n == 0 || n > 4 || len(data) < 1+n {
		return 0, -1
	}
	v := 0
	for i := 0; i < n; i++ {
		v = (v << 8) | int(data[1+i])
	}
	return v, 1 + n
}

// skipDER skips one DER element and returns the remaining data.
func skipDER(data []byte) (rest []byte, err error) {
	_, _, rest, err = readDER(data)
	return
}

// ── Timestamp extraction helpers ────────────────────────────────────────

// cryptAttributes 对应 Win32 CRYPT_ATTRIBUTES（64 位布局）。
type cryptAttributes struct {
	cAttr  uint32
	_      [4]byte // padding
	rgAttr uintptr // *CRYPT_ATTRIBUTE
}

// cryptAttribute 对应 Win32 CRYPT_ATTRIBUTE（64 位布局）。
type cryptAttribute struct {
	pszObjId uintptr // LPSTR
	cValue   uint32
	_        [4]byte // padding
	rgValue  uintptr // *CRYPT_ATTR_BLOB
}

// cryptBlob 对应 Win32 CRYPT_DATA_BLOB（64 位布局）。
type cryptBlob struct {
	cbData uint32
	_      [4]byte // padding
	pbData uintptr // *byte
}

// decodeTimestampFromAttrs parses the decoded CRYPT_ATTRIBUTES and returns
// the time of the countersignature, or the zero time when there is none.
func decodeTimestampFromAttrs(data []byte) time.Time {
	if len(data) < int(unsafe.Sizeof(cryptAttributes{})) {
		return time.Time{}
	}
	p := unsafe.Pointer(&data[0])
	attrs := (*cryptAttributes)(p)
	if attrs.cAttr == 0 {
		return time.Time{}
	}
	dataLen := uintptr(len(data))

	// rgAttr is an absolute pointer into the buffer — compute offset from base.
	attrOff := uintptr(attrs.rgAttr) - uintptr(p)
	if attrOff+unsafe.Sizeof(cryptAttribute{}) > dataLen {
		return time.Time{}
	}

	for i := uint32(0); i < attrs.cAttr; i++ {
		attr := (*cryptAttribute)(unsafe.Add(p, attrOff+uintptr(i)*unsafe.Sizeof(cryptAttribute{})))
		oidOff := uintptr(attr.pszObjId) - uintptr(p)
		if oidOff >= dataLen {
			continue
		}
		oid := readAnsiString(unsafe.Add(p, oidOff), 128)
		if oid != "1.3.6.1.4.1.311.3.3.1" {
			continue
		}

		// Found timestamp attribute — iterate values
		blobOff := uintptr(attr.rgValue) - uintptr(p)
		if blobOff+unsafe.Sizeof(cryptBlob{}) > dataLen {
			continue
		}
		for j := uint32(0); j < attr.cValue; j++ {
			blob := (*cryptBlob)(unsafe.Add(p, blobOff+uintptr(j)*unsafe.Sizeof(cryptBlob{})))
			if blob.cbData == 0 || blob.pbData == 0 {
				continue
			}
			dataOff := uintptr(blob.pbData) - uintptr(p)
			if dataOff+uintptr(blob.cbData) > dataLen {
				continue
			}
			tsBlob := unsafe.Slice((*byte)(unsafe.Add(p, dataOff)), blob.cbData)
			return decodeGenTimeFromContentInfo(tsBlob)
		}
	}

	return time.Time{}
}

// readAnsiString reads the null-terminated ANSI string at ptr, up to maxLen bytes.
func readAnsiString(ptr unsafe.Pointer, maxLen uintptr) string {
	if ptr == nil {
		return ""
	}
	var b []byte
	for i := uintptr(0); i < maxLen; i++ {
		c := *(*byte)(unsafe.Add(ptr, i))
		if c == 0 {
			break
		}
		b = append(b, c)
	}
	return string(b)
}

// decodeGenTimeFromContentInfo navigates PKCS7 ContentInfo → SignedData →
// encapContentInfo → eContent → TSTInfo → genTime and returns the time, or
// the zero time when data does not carry one.
func decodeGenTimeFromContentInfo(data []byte) time.Time {
	// ContentInfo SEQUENCE: { contentType OID, [0] EXPLICIT content }
	_, ciContent, _, err := readDER(data)
	if err != nil {
		return time.Time{}
	}

	// Skip contentType OID
	ciContent, err = skipDER(ciContent)
	if err != nil {
		return time.Time{}
	}

	// Read [0] EXPLICIT (tag 0xA0) — wraps SignedData
	_, sdWrapped, _, err := readDER(ciContent)
	if err != nil {
		return time.Time{}
	}

	// Unwrap SignedData SEQUENCE to get its content
	_, sdContent, _, err := readDER(sdWrapped)
	if err != nil {
		return time.Time{}
	}

	// Inside SignedData: { version, digestAlgorithms, encapContentInfo, ... }
	// Skip version and digestAlgorithms (fields at index 0 and 1)
	sdContent, err = skipDER(sdContent)
	if err != nil {
		return time.Time{}
	}
	sdContent, err = skipDER(sdContent)
	if err != nil {
		return time.Time{}
	}

	// Parse encapContentInfo SEQUENCE (field at index 2)
	_, eciContent, _, err := readDER(sdContent)
	if err != nil {
		return time.Time{}
	}

	// Skip eContentType OID
	eciContent, err = skipDER(eciContent)
	if err != nil {
		return time.Time{}
	}

	// Read eContent [0] EXPLICIT — wraps OCTET STRING
	_, eContentRaw, _, err := readDER(eciContent)
	if err != nil {
		return time.Time{}
	}

	// eContentRaw is OCTET STRING containing TSTInfo DER
	_, tstInfoBytes, _, err := readDER(eContentRaw)
	if err != nil {
		return time.Time{}
	}

	return decodeGenTime(tstInfoBytes)
}

// decodeGenTime decodes TSTInfo DER and returns its genTime field.
func decodeGenTime(data []byte) time.Time {
	var tsi struct {
		Version        int
		Policy         asn1.ObjectIdentifier
		MessageImprint asn1.RawValue
		SerialNumber   asn1.RawValue
		GenTime        time.Time `asn1:"generalized"`
	}
	// The trailing TSTInfo fields are not modelled, so unmarshalling can
	// report an error after GenTime has been filled in.
	if _, err := asn1.Unmarshal(data, &tsi); err != nil && tsi.GenTime.IsZero() {
		return time.Time{}
	}
	return tsi.GenTime
}
