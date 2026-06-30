//go:build windows

package sec

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/fs"
	"golang.org/x/sys/windows"
)

// ── Types ─────────────────────────────────────────────────────────────────

// SignerInfo 代表一条数字签名者的 Win32 原生信息。
// 每个 SignerInfo 对应 Windows 数字签名属性对话框中的一个签名条目。
type SignerInfo struct {
	SubjectCN   string // 签名者通用名（OID 2.5.4.3）
	SubjectO    string // 签名者组织（OID 2.5.4.10）
	SubjectOU   string // 签名者组织单位（OID 2.5.4.11），可选
	IssuerCN    string // 颁发者通用名
	IssuerO     string // 颁发者组织
	Serial      string // 证书序列号（十六进制）
	HashOID     string // 摘要算法 OID
	HashAlgo    string // 摘要算法可读名（如 "sha256"），由 OID→Name 映射表产生
	Timestamp   string // 该签名的签名时间（RFC3339），来自 countersignature
	TimestampCN string // 时间戳签名者 CN（可选）
	IsValid     bool   // 该条签名是否通过验证
	StatusMsg   string // 验证状态描述（空字符串 = 有效）
}

// FileSignature 包含文件的所有数字签名。
type FileSignature struct {
	Signers     []SignerInfo // 所有签名者列表
	SigningTime string       // 最早签名时间 RFC3339
}

// ── OID→HashAlgo 映射 ─────────────────────────────────────────────────────

var oidToHashAlgo = map[string]string{
	"1.3.14.3.2.26":               "sha1",
	"1.3.14.3.2.29":               "sha1",
	"2.16.840.1.101.3.4.2.1":     "sha256",
	"2.16.840.1.101.3.4.2.2":     "sha384",
	"2.16.840.1.101.3.4.2.3":     "sha512",
	"2.16.840.1.101.3.4.2.4":     "sha224",
	"1.2.840.113549.2.5":         "md5",
	"1.2.840.113549.2.7":         "md5",
	"1.2.840.10040.4.3":          "sha1",
	"1.2.840.10045.4.3.2":        "sha256",
	"1.2.840.10045.4.3.3":        "sha384",
	"1.2.840.10045.4.3.4":        "sha512",
}

// ── Public API ────────────────────────────────────────────────────────────

// VerifyFileSignatures 验证文件的所有数字签名并返回完整的签名列表。
//
// 与 VerifyFileSignature 不同，此函数枚举所有签名者而非只取最后一个证书。
//
// path - 目标文件路径（自动经过 NormalizePath 处理）。
//
// 返回 FileSignature 包含所有签名者信息。
// error 仅在操作失败时返回（文件不存在、权限不足等），
// "未签名"或"签名无效"不属于错误。
func VerifyFileSignatures(path string) (FileSignature, error) {
	path = fs.NormalizePath(path)
	if _, err := os.Stat(path); err != nil {
		return FileSignature{}, fmt.Errorf("VerifyFileSignatures: %w", err)
	}

	hresult, err := verifyWithWinTrust(path)
	if err != nil {
		return FileSignature{}, err
	}
	if hresult != 0 {
		// Not signed or signature invalid — empty result, not an error
		return FileSignature{}, nil
	}

	// Signature is valid — enumerate all signers
	return enumerateSigners(path)
}

// ── Internal: signer enumeration ──────────────────────────────────────────

// pointerByteSize returns 8 on 64-bit, 4 on 32-bit.
func pointerByteSize() int {
	if unsafe.Sizeof(uintptr(0)) == 8 {
		return 8
	}
	return 4
}

// cmsgSignerInfoOffsets precomputes byte offsets of CMSG_SIGNER_INFO fields
// for a given pointer size.
type cmsgSignerInfoOffsets struct {
	IssuerCB     int
	IssuerPB     int
	SerialCB     int
	SerialPB     int
	HashOID      int
	UnauthCAttr  int
	UnauthRAttr  int
	Size         int
}

func signerInfoOffsets(ps int) cmsgSignerInfoOffsets {
	if ps == 8 {
		return cmsgSignerInfoOffsets{
			IssuerCB:    8, // Issuer.cbData at offset 8 (4-byte dwVersion + 4-byte alignment padding)
			IssuerPB:    16,
			SerialCB:    24,
			SerialPB:    32,
			HashOID:     40,
			UnauthCAttr: 120,
			UnauthRAttr: 128,
			Size:        136,
		}
	}
	// 32-bit layout (no padding)
	return cmsgSignerInfoOffsets{
		IssuerCB:    4,
		IssuerPB:    8,
		SerialCB:    12,
		SerialPB:    16,
		HashOID:     20,
		UnauthCAttr: 60,
		UnauthRAttr: 64,
		Size:        68,
	}
}

// readUint32At reads a uint32 from data at offset off.
func readUint32At(data []byte, off int) uint32 {
	return binary.LittleEndian.Uint32(data[off:])
}

// readPtrAt reads a pointer-sized value from data at offset off.
func readPtrAt(data []byte, off int, ps int) uintptr {
	if ps == 8 {
		return uintptr(binary.LittleEndian.Uint64(data[off:]))
	}
	return uintptr(binary.LittleEndian.Uint32(data[off:]))
}

// enumerateSigners extracts all signer information from a signed file.
func enumerateSigners(path string) (FileSignature, error) {
	filePtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return FileSignature{}, err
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
		return FileSignature{}, nil
	}
	if hStore != 0 {
		defer windows.CertCloseStore(hStore, 0)
	}
	if hMsg != 0 {
		defer closeCryptMsg(uintptr(hMsg))
	}

	ps := pointerByteSize()
	offsets := signerInfoOffsets(ps)

	var signers []SignerInfo
	var earliestTimestamp string

	for i := 0; ; i++ {
		siData, err := cryptMsgGetParam(uintptr(hMsg), _CMSG_SIGNER_INFO_PARAM, uint32(i))
		if err != nil {
			break
		}
		if len(siData) < offsets.Size {
			break
		}

		signer := parseSignerInfo(siData, hStore, hMsg, i, ps, offsets)
		signers = append(signers, signer)

		// Track earliest timestamp for SigningTime
		if signer.Timestamp != "" && (earliestTimestamp == "" || signer.Timestamp < earliestTimestamp) {
			earliestTimestamp = signer.Timestamp
		}
	}

	if signers == nil {
		signers = []SignerInfo{} // Ensure non-nil slice
	}

	return FileSignature{
		Signers:     signers,
		SigningTime: earliestTimestamp,
	}, nil
}

// parseSignerInfo parses a single CMSG_SIGNER_INFO entry into a SignerInfo.
func parseSignerInfo(data []byte, hStore windows.Handle, hMsg windows.Handle, index int, ps int, off cmsgSignerInfoOffsets) SignerInfo {
	info := SignerInfo{IsValid: true}

	// Read Issuer blob
	issuerCB := readUint32At(data, off.IssuerCB)
	issuerPB := readPtrAt(data, off.IssuerPB, ps)

	// Read Serial blob
	serialCB := readUint32At(data, off.SerialCB)
	serialPB := readPtrAt(data, off.SerialPB, ps)

	// Read HashAlgorithm OID pointer
	hashOIDPtr := readPtrAt(data, off.HashOID, ps)

	// Extract HashAlgo OID string
	if hashOIDPtr != 0 {
		info.HashOID = readAnsiString(unsafe.Pointer(hashOIDPtr), 64)
		if name, ok := oidToHashAlgo[info.HashOID]; ok {
			info.HashAlgo = name
		}
	}

	// Build issuer and serial byte slices for cert matching
	var issuerBytes, serialBytes []byte
	if issuerPB != 0 && issuerCB > 0 {
		issuerBytes = unsafe.Slice((*byte)(unsafe.Pointer(issuerPB)), int(issuerCB))
	}
	if serialPB != 0 && serialCB > 0 {
		serialBytes = unsafe.Slice((*byte)(unsafe.Pointer(serialPB)), int(serialCB))
	}

	// Find matching cert in store
	cert := findCertInStoreByIssuerAndSerial(hStore, issuerBytes, serialBytes)
	if cert != nil {
		defer windows.CertFreeCertificateContext(cert)

		info.SubjectCN = getCertName(cert, _CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil)
		info.SubjectO = getCertName(cert, _CERT_NAME_ATTR_TYPE, 0, oidPtr(_szOID_ORGANIZATION_NAME))
		info.IssuerCN = getCertName(cert, _CERT_NAME_SIMPLE_DISPLAY_TYPE, _CERT_NAME_ISSUER_FLAG, nil)
		info.IssuerO = getCertName(cert, _CERT_NAME_ATTR_TYPE, _CERT_NAME_ISSUER_FLAG, oidPtr(_szOID_ORGANIZATION_NAME))

		if cert.CertInfo != nil {
			info.Serial = formatSerial(&cert.CertInfo.SerialNumber)
		}
	} else {
		info.IsValid = false
		info.StatusMsg = "signer certificate not found in store"
	}

	// Extract per-signer timestamp from unauth attrs
	info.Timestamp = extractTimestampForSigner(hMsg, uint32(index))

	return info
}

// findCertInStoreByIssuerAndSerial searches the certificate store for a cert
// matching the given issuer and serial number.
func findCertInStoreByIssuerAndSerial(hStore windows.Handle, issuerBytes, serialBytes []byte) *windows.CertContext {
	if hStore == 0 {
		return nil
	}

	var prev *windows.CertContext
	for {
		cert, err := windows.CertEnumCertificatesInStore(hStore, prev)
		if err != nil {
			break
		}
		prev = cert

		if cert.CertInfo == nil {
			continue
		}

		// Compare serial number
		if serialBytes != nil && cert.CertInfo.SerialNumber.Size == uint32(len(serialBytes)) {
			certSerial := unsafe.Slice(cert.CertInfo.SerialNumber.Data, int(cert.CertInfo.SerialNumber.Size))
			if !bytes.Equal(certSerial, serialBytes) {
				continue
			}
		} else {
			continue
		}

		// Compare issuer (when issuer data is available)
		if issuerBytes != nil && cert.CertInfo.Issuer.Size == uint32(len(issuerBytes)) {
			certIssuer := unsafe.Slice(cert.CertInfo.Issuer.Data, int(cert.CertInfo.Issuer.Size))
			if !bytes.Equal(certIssuer, issuerBytes) {
				continue
			}
		}

		// Both serial and issuer match — found the cert
		return windows.CertDuplicateCertificateContext(cert)
	}

	return nil
}

// extractTimestampForSigner extracts the timestamp from a specific signer's
// unauthenticated attributes.
func extractTimestampForSigner(hMsg windows.Handle, index uint32) string {
	if hMsg == 0 {
		return ""
	}

	data, err := cryptMsgGetParam(uintptr(hMsg), _CMSG_SIGNER_UNAUTH_ATTR_PARAM, index)
	if err != nil || len(data) == 0 {
		return ""
	}

	return decodeTimestampFromAttrs(data)
}
