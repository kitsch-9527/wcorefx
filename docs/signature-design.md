# Signature verification

`security.VerifySignature(path)` asks Windows whether it trusts the signature
of a file, with `WinVerifyTrustEx`, and then reads the signers of the
signature from the message with `CryptQueryObject` and `CryptMsgGetParam`.

## API

```go
func VerifySignature(path string) (FileSignature, error)
```

`VerifySignature` returns an error only when the operation fails: the file
does not exist, the caller may not read it, or the signing API itself fails.
A file without a signature, or with a signature that Windows does not trust,
is a result, not an error.

```go
type FileSignature struct {
	Trusted     bool
	Signers     []SignerInfo
	SigningTime time.Time
}
```

A signature that Windows trusts has `Trusted` set. The signers describe the
certificates, and `SigningTime` is the earliest timestamp that the signers
record, which is the zero time for a signature without one.

## How the trust decision and the signers come apart

`WinVerifyTrustEx` decides the trust of the whole file. It reports
`TRUST_E_NOSIGNATURE` for a file without a signature and
`TRUST_E_SUBJECT_FORMAT_UNKNOWN` for a file that is not a program; this
package turns both into a result with `Trusted` unset, and every other
failure of the call into a result that says so.

The signers come from the message of an embedded signature, which
`CryptQueryObject` returns. A file that is signed through a catalog has no
such message, and the result carries the trust decision alone.

For each signer, the package reads the certificate that the issuer and the
serial number identify, and the names of the subject and of the issuer from
it, through `CertGetNameString`. The issuer and the serial number are byte
strings of the message, and the package compares them with the certificate
of the store instead of trusting the message to name the certificate.

## Timestamps

The signature time comes from the RFC 3161 timestamp that the signer records
in the unauthenticated attributes of the message: the attribute
`1.3.6.1.4.1.311.3.3.1`, whose value is a PKCS #7 ContentInfo. The package
follows the ContentInfo to its SignedData, the encapsulated content and the
TSTInfo in it, and reads the generalized time there.

The walk keeps to the buffer that holds the message: every pointer that the
attributes record is checked against the buffer before the package follows
it. `encoding/asn1` reads the TSTInfo, and the package ignores the warning
that it reports for the fractional seconds of the time.

## Structures

The structures of the API live in `security/signer.go` and
`security/signature.go`. Their layout follows the width of a pointer, which
Go lays out as the C compiler of Windows does, and
`security/layout_test.go` asserts the size and the offsets on both
architectures. The 64-bit fields of the message hold no structure of a fixed
width that a 32-bit build would read at the wrong offset.
