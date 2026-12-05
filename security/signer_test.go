//go:build windows

package security_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/kitsch-9527/wcorefx/security"
)

// kernel32Path returns the path of a system file that Windows signs, or skips
// the test when it cannot be found.
func kernel32Path(t *testing.T) string {
	t.Helper()
	path := filepath.Join(os.Getenv("SystemRoot"), "System32", "kernel32.dll")
	if _, err := os.Stat(path); err != nil {
		t.Skipf("no signed system file to verify: %v", err)
	}
	return path
}

func TestVerifySignatureSignedFile(t *testing.T) {
	path := kernel32Path(t)

	got, err := security.VerifySignature(path)
	if err != nil {
		t.Fatalf("VerifySignature(%q): %v", path, err)
	}
	if !got.Trusted {
		t.Errorf("VerifySignature(%q) reported an untrusted signature", path)
	}
	if len(got.Signers) == 0 {
		t.Fatalf("VerifySignature(%q) returned no signers for a signed file", path)
	}
	for i, signer := range got.Signers {
		if !signer.Valid {
			t.Errorf("signers[%d] is not valid: %s", i, signer.Status)
		}
		if signer.SubjectCommonName == "" || signer.IssuerCommonName == "" {
			t.Errorf("signers[%d] has an empty subject or issuer: %+v", i, signer)
		}
		if signer.SerialNumber == "" || signer.HashAlgorithmOID == "" {
			t.Errorf("signers[%d] has an empty serial number or digest: %+v", i, signer)
		}
		if signer.HashAlgorithm == "" {
			t.Errorf("signers[%d] has an unknown digest algorithm %q", i, signer.HashAlgorithmOID)
		}
		// The organization names are logged rather than asserted, so that
		// the first run on a new Windows version shows what the attribute
		// query returns.
		t.Logf("signers[%d]: organization %q, unit %q, issuer organization %q",
			i, signer.SubjectOrganization, signer.SubjectOrganizationalUnit, signer.IssuerOrganization)
	}
	if got.SigningTime.IsZero() {
		t.Error("SigningTime is zero although kernel32.dll is time-stamped")
	}
}

func TestVerifySignatureUnsignedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unsigned.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := security.VerifySignature(path)
	if err != nil {
		t.Fatalf("VerifySignature(%q): %v", path, err)
	}
	if got.Trusted {
		t.Error("VerifySignature reported an unsigned file as trusted")
	}
	if len(got.Signers) != 0 {
		t.Errorf("VerifySignature returned %d signers for an unsigned file", len(got.Signers))
	}
}

func TestVerifySignatureMissingFile(t *testing.T) {
	if _, err := security.VerifySignature(filepath.Join(t.TempDir(), "missing.exe")); err == nil {
		t.Error("VerifySignature returned no error for a file that does not exist")
	}
}
