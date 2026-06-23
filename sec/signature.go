//go:build windows

package sec

import (
	"encoding/asn1"
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/fs"
	"golang.org/x/sys/windows"
)

// SignatureStatus 表示文件数字签名的验证状态。
type SignatureStatus int

const (
	// StatusUnsigned 文件未签名。
	StatusUnsigned SignatureStatus = iota
	// StatusValid 文件签名有效。
	StatusValid
	// StatusInvalid 文件签名存在但验证失败（被篡改、证书不可信等）。
	StatusInvalid
)

// String 返回 SignatureStatus 的可读表示。
func (s SignatureStatus) String() string {
	switch s {
	case StatusUnsigned:
		return "unsigned"
	case StatusValid:
		return "valid"
	case StatusInvalid:
		return "invalid"
	default:
		return fmt.Sprintf("SignatureStatus(%d)", int(s))
	}
}

// GoString 实现 fmt.GoStringer。
func (s SignatureStatus) GoString() string {
	switch s {
	case StatusUnsigned:
		return "StatusUnsigned"
	case StatusValid:
		return "StatusValid"
	case StatusInvalid:
		return "StatusInvalid"
	default:
		return fmt.Sprintf("SignatureStatus(%d)", int(s))
	}
}

// SignatureInfo 包含文件数字签名验证的完整结果。
type SignatureInfo struct {
	Status    SignatureStatus `json:"status"`
	SubjectCN string          `json:"subject_cn,omitempty"`
	SubjectO  string          `json:"subject_o,omitempty"`
	IssuerCN  string          `json:"issuer_cn,omitempty"`
	IssuerO   string          `json:"issuer_o,omitempty"`
	Serial    string          `json:"serial,omitempty"`
	Timestamp string          `json:"timestamp,omitempty"`
}

// ── HRESULT constants from WinVerifyTrust ──────────────────────────────

const (
	_TRUST_E_SUBJECT_FORMAT_UNKNOWN = 0x800B0003
	_TRUST_E_NOSIGNATURE            = 0x800B0100
	_TRUST_E_BAD_DIGEST             = 0x80096010
	_TRUST_E_SUBJECT_NOT_TRUSTED    = 0x800B0004
	_CERT_E_UNTRUSTEDROOT           = 0x800B0109
	_CERT_E_CHAINING                = 0x800B010A
	_CERT_E_EXPIRED                 = 0x800B0101
)

// hresultToStatus maps WinVerifyTrust HRESULT errors to SignatureStatus.
func hresultToStatus(errno uint32) SignatureStatus {
	switch errno {
	case _TRUST_E_NOSIGNATURE, _TRUST_E_SUBJECT_FORMAT_UNKNOWN:
		return StatusUnsigned
	case _TRUST_E_BAD_DIGEST, _TRUST_E_SUBJECT_NOT_TRUSTED,
		_CERT_E_UNTRUSTEDROOT, _CERT_E_CHAINING, _CERT_E_EXPIRED:
		return StatusInvalid
	default:
		return StatusInvalid
	}
}

// lastCertInStore 枚举证书存储中的所有证书并返回最后一个。
// 在 Authenticode 签名中，最后一个证书是叶子证书（签名者证书）。
// 调用者必须使用 CertFreeCertificateContext 释放返回的上下文。
func lastCertInStore(hStore windows.Handle) *windows.CertContext {
	var last *windows.CertContext
	var prev *windows.CertContext
	for {
		// CertEnumCertificatesInStore frees pPrevCertContext internally,
		// so we duplicate the current cert to keep it alive.
		cert, err := windows.CertEnumCertificatesInStore(hStore, prev)
		if err != nil {
			break
		}
		prev = cert
		dup := windows.CertDuplicateCertificateContext(cert)
		if last != nil {
			windows.CertFreeCertificateContext(last)
		}
		last = dup
	}
	return last
}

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
	_szOID_ORGANIZATION_NAME = ansiBytes("2.5.4.10")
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
	// DER INTEGER is big-endian; reverse to display in conventional order.
	// Go tooling typically shows serial as colon-separated hex big-endian.
	bytes := unsafe.Slice(blob.Data, int(blob.Size))
	return fmt.Sprintf("%x", bytes)
}

// verifyWithWinTrust 使用 WinVerifyTrustEx 验证文件签名，返回原始 HRESULT。
func verifyWithWinTrust(path string) (uintptr, error) {
	path = fs.NormalizePath(path)
	filePtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 1, err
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
		// Close the verification
		winT.StateAction = windows.WTD_STATEACTION_CLOSE
		windows.WinVerifyTrustEx(0, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &winT)
	}()

	err = windows.WinVerifyTrustEx(0, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &winT)
	if err == nil {
		return 0, nil
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return uintptr(errno), nil
	}
	return 1, err
}

// extractSignerInfo 使用 CryptQueryObject 从已签名文件中提取签名者信息。
// 仅当 WinVerifyTrust 确认签名有效后才调用此函数。
func extractSignerInfo(path string) SignatureInfo {
	info := SignatureInfo{Status: StatusValid}

	path = fs.NormalizePath(path)
	filePtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return info
	}

	var hStore, hMsg windows.Handle
	err = windows.CryptQueryObject(
		windows.CERT_QUERY_OBJECT_FILE,
		unsafe.Pointer(filePtr),
		windows.CERT_QUERY_CONTENT_FLAG_ALL,
		windows.CERT_QUERY_FORMAT_FLAG_ALL,
		0,
		nil, nil, nil,
		&hStore, &hMsg, nil,
	)
	if err != nil {
		// Not an embedded-signed file (e.g. catalog-signed); valid but no details.
		info.Status = StatusValid
		return info
	}
	if hStore != 0 {
		defer windows.CertCloseStore(hStore, 0)
	}
	if hMsg != 0 {
		defer closeCryptMsg(uintptr(hMsg))
	}

	// Find the signer certificate by enumeration.
	// CERT_FIND_SIGNER (0x80007) is unreliable with CryptQueryObject handles,
	// so enumerate all certs and take the last one, which is the leaf/signer
	// cert in the Authenticode certificate chain.
	signerCert := lastCertInStore(hStore)
	if signerCert == nil {
		return info
	}
	defer windows.CertFreeCertificateContext(signerCert)

	// Extract subject information
	info.SubjectCN = getCertName(signerCert, _CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil)
	info.SubjectO = getCertName(signerCert, _CERT_NAME_ATTR_TYPE, 0, oidPtr(_szOID_ORGANIZATION_NAME))

	// Extract issuer information (add CERT_NAME_ISSUER_FLAG)
	info.IssuerCN = getCertName(signerCert, _CERT_NAME_SIMPLE_DISPLAY_TYPE, _CERT_NAME_ISSUER_FLAG, nil)
	info.IssuerO = getCertName(signerCert, _CERT_NAME_ATTR_TYPE, _CERT_NAME_ISSUER_FLAG, oidPtr(_szOID_ORGANIZATION_NAME))

	// Extract serial number
	if signerCert.CertInfo != nil {
		info.Serial = formatSerial(&signerCert.CertInfo.SerialNumber)
	}

	// Try to extract timestamp
	info.Timestamp = extractTimestamp(hMsg)

	return info
}

// extractTimestamp 从 unauthenticated attributes 中提取签名时间戳（RFC3339）。
//
// 使用 CryptMsgGetParam 获取未认证属性的原始 DER 编码，然后逐层解析
// PKCS7 ContentInfo → SignedData → encapContentInfo → TSTInfo → genTime。
func extractTimestamp(hMsg windows.Handle) string {
	if hMsg == 0 {
		return ""
	}

	data, err := cryptMsgGetParam(uintptr(hMsg), _CMSG_SIGNER_UNAUTH_ATTR_PARAM, 0)
	if err != nil || len(data) == 0 {
		return ""
	}

	return decodeTimestampFromAttrs(data)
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

// decodeTimestampFromAttrs 解析已解码的 CRYPT_ATTRIBUTES，提取时间戳。
func decodeTimestampFromAttrs(data []byte) string {
	if len(data) < int(unsafe.Sizeof(cryptAttributes{})) {
		return ""
	}
	p := unsafe.Pointer(&data[0])
	attrs := (*cryptAttributes)(p)
	if attrs.cAttr == 0 {
		return ""
	}
	dataLen := uintptr(len(data))

	// rgAttr is an absolute pointer into the buffer — compute offset from base.
	attrOff := uintptr(attrs.rgAttr) - uintptr(p)
	if attrOff+unsafe.Sizeof(cryptAttribute{}) > dataLen {
		return ""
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

	return ""
}

// readAnsiString 从 ptr 开始读取以 null 结尾的 ANSI 字符串，最多 maxLen 字节。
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
// encapContentInfo → eContent → TSTInfo → genTime.
func decodeGenTimeFromContentInfo(data []byte) string {
	// ContentInfo SEQUENCE: { contentType OID, [0] EXPLICIT content }
	_, ciContent, _, err := readDER(data)
	if err != nil {
		return ""
	}

	// Skip contentType OID
	ciContent, err = skipDER(ciContent)
	if err != nil {
		return ""
	}

	// Read [0] EXPLICIT (tag 0xA0) — wraps SignedData
	_, sdWrapped, _, err := readDER(ciContent)
	if err != nil {
		return ""
	}

	// Unwrap SignedData SEQUENCE to get its content
	_, sdContent, _, err := readDER(sdWrapped)
	if err != nil {
		return ""
	}

	// Inside SignedData: { version, digestAlgorithms, encapContentInfo, ... }
	// Skip version and digestAlgorithms (fields at index 0 and 1)
	sdContent, err = skipDER(sdContent)
	if err != nil {
		return ""
	}
	sdContent, err = skipDER(sdContent)
	if err != nil {
		return ""
	}

	// Parse encapContentInfo SEQUENCE (field at index 2)
	_, eciContent, _, err := readDER(sdContent)
	if err != nil {
		return ""
	}

	// Skip eContentType OID
	eciContent, err = skipDER(eciContent)
	if err != nil {
		return ""
	}

	// Read eContent [0] EXPLICIT — wraps OCTET STRING
	_, eContentRaw, _, err := readDER(eciContent)
	if err != nil {
		return ""
	}

	// eContentRaw is OCTET STRING containing TSTInfo DER
	_, tstInfoBytes, _, err := readDER(eContentRaw)
	if err != nil {
		return ""
	}

	return decodeGenTime(tstInfoBytes)
}

// decodeGenTime decodes TSTInfo SEQUENCE and returns genTime as RFC3339.
func decodeGenTime(data []byte) string {
	var tsi struct {
		Version         int
		Policy          asn1.ObjectIdentifier
		MessageImprint  asn1.RawValue
		SerialNumber    asn1.RawValue
		GenTime         time.Time `asn1:"generalized"`
	}
	asn1.Unmarshal(data, &tsi) //nolint:errcheck — GenTime may have fractional seconds that trigger asn1 round-trip warning
	if tsi.GenTime.IsZero() {
		return ""
	}
	return tsi.GenTime.Format(time.RFC3339)
}

// VerifyFileSignature 验证文件数字签名并返回完整的签名信息。
//   path - 目标文件路径。
//   返回包含签名状态和签名者信息的 SignatureInfo。
//   error 仅在操作失败时返回（文件不存在、权限不足等），"未签名"或"签名无效"不属于错误。
func VerifyFileSignature(path string) (SignatureInfo, error) {
	path = fs.NormalizePath(path)
	if _, err := os.Stat(path); err != nil {
		return SignatureInfo{}, fmt.Errorf("VerifyFileSignature: %w", err)
	}

	hresult, err := verifyWithWinTrust(path)
	if err != nil {
		return SignatureInfo{}, err
	}

	if hresult != 0 {
		return SignatureInfo{Status: hresultToStatus(uint32(hresult))}, nil
	}

	// Signature valid — extract signer info
	return extractSignerInfo(path), nil
}
