//go:build windows

package security_test

import (
	"errors"
	"reflect"
	"testing"

	"github.com/kitsch-9527/wcorefx/internal/testutil"
	"github.com/kitsch-9527/wcorefx/security"
	"golang.org/x/sys/windows"
)

// changeNotifyName is held and enabled by every process token.
const changeNotifyName = "SeChangeNotifyPrivilege"

func TestIsAdmin(t *testing.T) {
	admin, err := security.IsAdmin()
	if err != nil {
		t.Fatalf("IsAdmin: %v", err)
	}

	// An elevated token always carries the Administrators group. The
	// converse does not hold, because the group can be present for deny
	// only in a filtered token.
	elevated, err := security.IsElevated(windows.GetCurrentProcessToken())
	if err != nil {
		t.Fatalf("IsElevated: %v", err)
	}
	if elevated && !admin {
		t.Error("IsAdmin = false although the process token is elevated")
	}
}

func TestIsElevatedMatchesProcessQuery(t *testing.T) {
	want, err := security.IsElevated(windows.GetCurrentProcessToken())
	if err != nil {
		t.Fatalf("IsElevated: %v", err)
	}

	got, err := security.IsProcessElevated(windows.CurrentProcess())
	if err != nil {
		t.Fatalf("IsProcessElevated: %v", err)
	}
	if got != want {
		t.Errorf("IsProcessElevated = %v, want %v", got, want)
	}
}

func TestIsProcessElevatedInvalidHandle(t *testing.T) {
	if _, err := security.IsProcessElevated(0); err == nil {
		t.Error("IsProcessElevated with a zero handle returned no error")
	}
}

func TestTokenPrivileges(t *testing.T) {
	privileges, err := security.TokenPrivileges(windows.GetCurrentProcessToken())
	if err != nil {
		t.Fatalf("TokenPrivileges: %v", err)
	}
	if len(privileges) == 0 {
		t.Fatal("TokenPrivileges returned no privileges")
	}
	for i, privilege := range privileges {
		if privilege.Name == "" {
			t.Errorf("privileges[%d] has an empty name", i)
		}
	}

	for _, privilege := range privileges {
		if privilege.Name != changeNotifyName {
			continue
		}
		attributes := privilege.Attributes
		if !attributes.IsEnabled() || !attributes.IsEnabledByDefault() || attributes.IsRemoved() {
			t.Errorf("%s has attributes %v, want an enabled privilege", changeNotifyName, attributes)
		}
		return
	}
	t.Errorf("%s is not among the %d privileges", changeNotifyName, len(privileges))
}

func TestProcessPrivilegesMatchesTokenPrivileges(t *testing.T) {
	want, err := security.TokenPrivileges(windows.GetCurrentProcessToken())
	if err != nil {
		t.Fatalf("TokenPrivileges: %v", err)
	}

	got, err := security.ProcessPrivileges(windows.CurrentProcess())
	if err != nil {
		t.Fatalf("ProcessPrivileges: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("ProcessPrivileges = %v, want %v", got, want)
	}
}

func TestTokenPrivilegesInvalidToken(t *testing.T) {
	if _, err := security.TokenPrivileges(windows.Token(0)); err == nil {
		t.Error("TokenPrivileges with a zero token returned no error")
	}
}

func TestTokenGroups(t *testing.T) {
	groups, err := security.TokenGroups(windows.GetCurrentProcessToken())
	if err != nil {
		t.Fatalf("TokenGroups: %v", err)
	}
	if len(groups) == 0 {
		t.Fatal("TokenGroups returned no groups")
	}
	for i, group := range groups {
		if group.SID == "" {
			t.Errorf("groups[%d] has an empty SID", i)
		}
		if group.Name == "" {
			t.Errorf("groups[%d] (%s) has an empty name", i, group.SID)
		}
	}

	// S-1-1-0, Everyone, is enabled in every token.
	for _, group := range groups {
		if group.SID != "S-1-1-0" {
			continue
		}
		if !group.Attributes.IsEnabled() {
			t.Errorf("Everyone has attributes %v, want an enabled group", group.Attributes)
		}
		return
	}
	t.Error("Everyone (S-1-1-0) is not among the groups")
}

func TestPrivilegeName(t *testing.T) {
	tests := []struct {
		name    string
		in      windows.LUID
		want    string
		wantErr bool
	}{
		{name: "known privilege", in: luidOf(t, "SeDebugPrivilege"), want: "SeDebugPrivilege"},
		{
			name:    "unknown privilege",
			in:      windows.LUID{LowPart: 0xffffffff, HighPart: 0x7fff},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := security.PrivilegeName(tt.in)
			if (err != nil) != tt.wantErr {
				t.Fatalf("PrivilegeName(%v) returned %q, %v; want error %v", tt.in, got, err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("PrivilegeName(%v) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// luidOf resolves a privilege name to its LUID on the local system.
func luidOf(t *testing.T, name string) windows.LUID {
	t.Helper()
	var luid windows.LUID
	err := windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr(name), &luid)
	if err != nil {
		t.Fatalf("LookupPrivilegeValue(%q): %v", name, err)
	}
	return luid
}

func TestLookupAccount(t *testing.T) {
	tests := []struct {
		name           string
		authority      windows.SidIdentifierAuthority
		subAuthorities []uint32
		wantDomain     string
		wantName       string
		wantErr        bool
	}{
		{
			name:           "built-in Administrators",
			authority:      windows.SECURITY_NT_AUTHORITY,
			subAuthorities: []uint32{windows.SECURITY_BUILTIN_DOMAIN_RID, windows.DOMAIN_ALIAS_RID_ADMINS},
			wantDomain:     "BUILTIN",
			wantName:       "Administrators",
		},
		{
			name:           "account that does not exist",
			authority:      windows.SECURITY_NT_AUTHORITY,
			subAuthorities: []uint32{21, 1, 2, 3, 4, 5},
			wantErr:        true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sid := allocateSID(t, tt.authority, tt.subAuthorities...)
			defer windows.FreeSid(sid)

			got, err := security.LookupAccount(sid)
			if (err != nil) != tt.wantErr {
				t.Fatalf("LookupAccount(%s) returned %+v, %v; want error %v", sid, got, err, tt.wantErr)
			}
			if got.Domain != tt.wantDomain || got.Name != tt.wantName {
				t.Errorf("LookupAccount(%s) = %q, %q; want %q, %q", sid, got.Domain, got.Name, tt.wantDomain, tt.wantName)
			}
		})
	}
}

// allocateSID builds a SID from an identifier authority and its
// sub-authorities, at most eight of them.
func allocateSID(t *testing.T, authority windows.SidIdentifierAuthority, subAuthorities ...uint32) *windows.SID {
	t.Helper()
	var sub [8]uint32
	copy(sub[:], subAuthorities)
	var sid *windows.SID
	err := windows.AllocateAndInitializeSid(&authority, byte(len(subAuthorities)),
		sub[0], sub[1], sub[2], sub[3], sub[4], sub[5], sub[6], sub[7], &sid)
	if err != nil {
		t.Fatalf("AllocateAndInitializeSid: %v", err)
	}
	return sid
}

func TestEnablePrivilegeUnknown(t *testing.T) {
	err := security.EnablePrivilege("SeNoSuchPrivilege")
	if err == nil || errors.Is(err, security.ErrPrivilegeNotHeld) {
		t.Fatalf("EnablePrivilege with an unknown name returned %v, want an error other than ErrPrivilegeNotHeld", err)
	}
}

func TestEnablePrivilegeDebug(t *testing.T) {
	err := security.EnableDebugPrivilege()
	if err == nil {
		if !isEnabled(t, "SeDebugPrivilege") {
			t.Error("EnableDebugPrivilege succeeded but SeDebugPrivilege is not enabled")
		}
		return
	}
	// The privilege is not held when the test process runs without
	// administrator rights; every other failure is a failure of the test.
	if !errors.Is(err, security.ErrPrivilegeNotHeld) {
		t.Errorf("EnableDebugPrivilege: %v", err)
	}
}

// isEnabled reports whether the current process token holds privilege name in
// the enabled state.
func isEnabled(t *testing.T, name string) bool {
	t.Helper()
	privileges, err := security.TokenPrivileges(windows.GetCurrentProcessToken())
	if err != nil {
		t.Fatalf("TokenPrivileges: %v", err)
	}
	for _, privilege := range privileges {
		if privilege.Name == name {
			return privilege.Attributes.IsEnabled()
		}
	}
	return false
}

func TestDisablePrivilege(t *testing.T) {
	testutil.StateChanging(t)

	// SeChangeNotifyPrivilege is held by every token and starts enabled.
	if err := security.DisablePrivilege(changeNotifyName); err != nil {
		t.Fatalf("DisablePrivilege(%q): %v", changeNotifyName, err)
	}
	t.Cleanup(func() {
		if err := security.EnablePrivilege(changeNotifyName); err != nil {
			t.Errorf("restore %s: %v", changeNotifyName, err)
		}
	})
	if isEnabled(t, changeNotifyName) {
		t.Errorf("%s is still enabled after DisablePrivilege", changeNotifyName)
	}

	// A disabled privilege stays in the token and can be enabled again.
	if err := security.EnablePrivilege(changeNotifyName); err != nil {
		t.Fatalf("EnablePrivilege(%q): %v", changeNotifyName, err)
	}
	if !isEnabled(t, changeNotifyName) {
		t.Errorf("%s is not enabled after EnablePrivilege", changeNotifyName)
	}
}

func TestDomainInfo(t *testing.T) {
	info, err := security.DomainInfo()
	if err != nil {
		t.Fatalf("DomainInfo: %v", err)
	}
	if info.Name == "" {
		t.Error("DomainInfo returned an empty name")
	}
	switch info.Status {
	case security.JoinStatusWorkgroup, security.JoinStatusDomain:
	default:
		t.Errorf("DomainInfo returned status %v", info.Status)
	}
}
