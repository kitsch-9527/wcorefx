//go:build windows

package security

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"time"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/file"
	"golang.org/x/sys/windows"
)

// ── Types ─────────────────────────────────────────────────────────────────

// SignerInfo describes one of the certificates that sign a file.
type SignerInfo struct {
	// SubjectCommonName, SubjectOrganization and
	// SubjectOrganizationalUnit name the signer. The organizational unit
	// is empty when the certificate does not carry one.
	SubjectCommonName         string
	SubjectOrganization       string
	SubjectOrganizationalUnit string
	// IssuerCommonName and IssuerOrganization name the certification
	// authority that issued the certificate.
	IssuerCommonName   string
	IssuerOrganization string
	// SerialNumber is the serial number of the certificate in hexadecimal.
	SerialNumber string
	// HashAlgorithmOID identifies the digest algorithm by object identifier
	// and HashAlgorithm names it, such as "sha256". HashAlgorithm is empty
	// for algorithms this package does not know.
	HashAlgorithmOID string
	HashAlgorithm    string
	// SigningTime is the time of the countersignature. It is the zero time
	// when the signature is not time-stamped.
	SigningTime time.Time
	// Valid reports whether the signer's certificate was found and the
	// signature accepted. Status describes the problem when it is not.
	Valid  bool
	Status string
}

// FileSignature is the result of verifying the signature of a file.
type FileSignature struct {
	// Trusted reports whether Windows trusts the signature of the file,
	// including a signature from a catalog file that covers it.
	Trusted bool
	// Signers lists the certificates embedded in the file, in the order of
	// the signature. It is empty when the file is unsigned or signed
	// through a catalog.
	Signers []SignerInfo
	// SigningTime is the earliest countersignature time of Signers. It is
	// the zero time when none of them is time-stamped.
	SigningTime time.Time
}

// oidToHashAlgo maps digest algorithm object identifiers to their names.
var oidToHashAlgo = map[string]string{
	"1.3.14.3.2.26":          "sha1",
	"1.3.14.3.2.29":          "sha1",
	"2.16.840.1.101.3.4.2.1": "sha256",
	"2.16.840.1.101.3.4.2.2": "sha384",
	"2.16.840.1.101.3.4.2.3": "sha512",
	"2.16.840.1.101.3.4.2.4": "sha224",
	"1.2.840.113549.2.5":     "md5",
	"1.2.840.113549.2.7":     "md5",
	"1.2.840.10040.4.3":      "sha1",
	"1.2.840.10045.4.3.2":    "sha256",
	"1.2.840.10045.4.3.3":    "sha384",
	"1.2.840.10045.4.3.4":    "sha512",
}

// ── Public API ────────────────────────────────────────────────────────────

// VerifySignature verifies the authenticode signature of the file at path
// and enumerates its signers.
//
// An unsigned file or a file whose signature Windows does not trust is not an
// error: Trusted reports the outcome and Signers is empty. Signers is also
// empty for a file that is signed through a catalog, because its signature
// is not embedded. The error reports only failures to examine the file, such
// as a path that does not exist.
func VerifySignature(path string) (FileSignature, error) {
	path = file.NormalizePath(path)
	if _, err := os.Stat(path); err != nil {
		return FileSignature{}, fmt.Errorf("stat %q: %w", path, err)
	}

	trusted, err := verifyWithWinTrust(path)
	if err != nil {
		return FileSignature{}, err
	}
	if !trusted {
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
	IssuerCB    int
	IssuerPB    int
	SerialCB    int
	SerialPB    int
	HashOID     int
	UnauthCAttr int
	UnauthRAttr int
	Size        int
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

// readPtrAt reads the pointer stored at data[off] and returns it as a typed
// pointer. The slot is read with the native pointer size, so the value never
// passes through uintptr.
func readPtrAt(data []byte, off int) *byte {
	return *(**byte)(unsafe.Pointer(&data[off]))
}

// enumerateSigners extracts all signer information from a signed file.
func enumerateSigners(path string) (FileSignature, error) {
	filePtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return FileSignature{Trusted: true}, fmt.Errorf("encode path: %w", err)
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
		return FileSignature{Trusted: true}, nil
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
	var earliest time.Time

	for i := 0; ; i++ {
		siData, err := cryptMsgGetParam(uintptr(hMsg), _CMSG_SIGNER_INFO_PARAM, uint32(i))
		if err != nil {
			break
		}
		if len(siData) < offsets.Size {
			break
		}

		signer := parseSignerInfo(siData, hStore, hMsg, i, offsets)
		signers = append(signers, signer)

		if !signer.SigningTime.IsZero() && (earliest.IsZero() || signer.SigningTime.Before(earliest)) {
			earliest = signer.SigningTime
		}
	}

	return FileSignature{
		Trusted:     true,
		Signers:     signers,
		SigningTime: earliest,
	}, nil
}

// parseSignerInfo parses a single CMSG_SIGNER_INFO entry into a SignerInfo.
func parseSignerInfo(data []byte, hStore windows.Handle, hMsg windows.Handle, index int, off cmsgSignerInfoOffsets) SignerInfo {
	info := SignerInfo{Valid: true}

	// Read Issuer blob
	issuerCB := readUint32At(data, off.IssuerCB)
	issuerPB := readPtrAt(data, off.IssuerPB)

	// Read Serial blob
	serialCB := readUint32At(data, off.SerialCB)
	serialPB := readPtrAt(data, off.SerialPB)

	// Read HashAlgorithm OID pointer
	hashOIDPtr := readPtrAt(data, off.HashOID)

	// Extract HashAlgo OID string
	if hashOIDPtr != nil {
		info.HashAlgorithmOID = readAnsiString(unsafe.Pointer(hashOIDPtr), 64)
		if name, ok := oidToHashAlgo[info.HashAlgorithmOID]; ok {
			info.HashAlgorithm = name
		}
	}

	// Build issuer and serial byte slices for cert matching
	var issuerBytes, serialBytes []byte
	if issuerPB != nil && issuerCB > 0 {
		issuerBytes = unsafe.Slice(issuerPB, int(issuerCB))
	}
	if serialPB != nil && serialCB > 0 {
		serialBytes = unsafe.Slice(serialPB, int(serialCB))
	}

	// Find matching cert in store
	cert := findCertInStoreByIssuerAndSerial(hStore, issuerBytes, serialBytes)
	if cert != nil {
		defer windows.CertFreeCertificateContext(cert)

		info.SubjectCommonName = getCertName(cert, _CERT_NAME_SIMPLE_DISPLAY_TYPE, 0, nil)
		info.SubjectOrganization = getCertName(cert, _CERT_NAME_ATTR_TYPE, 0, oidPtr(_szOID_ORGANIZATION_NAME))
		info.SubjectOrganizationalUnit = getCertName(cert, _CERT_NAME_ATTR_TYPE, 0, oidPtr(_szOID_ORGANIZATIONAL_UNIT_NAME))
		info.IssuerCommonName = getCertName(cert, _CERT_NAME_SIMPLE_DISPLAY_TYPE, _CERT_NAME_ISSUER_FLAG, nil)
		info.IssuerOrganization = getCertName(cert, _CERT_NAME_ATTR_TYPE, _CERT_NAME_ISSUER_FLAG, oidPtr(_szOID_ORGANIZATION_NAME))

		if cert.CertInfo != nil {
			info.SerialNumber = formatSerial(&cert.CertInfo.SerialNumber)
		}
	} else {
		info.Valid = false
		info.Status = "signer certificate not found in store"
	}

	// Extract per-signer timestamp from unauth attrs
	info.SigningTime = extractTimestampForSigner(hMsg, uint32(index))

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

// extractTimestampForSigner returns the countersignature time of the signer
// index from its unauthenticated attributes, or the zero time when the signer
// is not time-stamped.
func extractTimestampForSigner(hMsg windows.Handle, index uint32) time.Time {
	if hMsg == 0 {
		return time.Time{}
	}

	data, err := cryptMsgGetParam(uintptr(hMsg), _CMSG_SIGNER_UNAUTH_ATTR_PARAM, index)
	if err != nil || len(data) == 0 {
		return time.Time{}
	}

	return decodeTimestampFromAttrs(data)
}
