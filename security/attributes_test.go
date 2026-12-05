//go:build windows

package security_test

import (
	"testing"

	"github.com/kitsch-9527/wcorefx/security"
)

func TestPrivilegeAttributesString(t *testing.T) {
	tests := []struct {
		name string
		in   security.PrivilegeAttributes
		want string
	}{
		{name: "no flags", in: 0, want: "Disabled"},
		{name: "enabled by default", in: security.PrivilegeEnabledByDefault, want: "EnabledByDefault"},
		{name: "enabled", in: security.PrivilegeEnabled, want: "Enabled"},
		{name: "removed", in: security.PrivilegeRemoved, want: "Removed"},
		{name: "used for access", in: security.PrivilegeUsedForAccess, want: "UsedForAccess"},
		{
			name: "several flags",
			in:   security.PrivilegeEnabledByDefault | security.PrivilegeEnabled,
			want: "EnabledByDefault|Enabled",
		},
		{
			name: "all flags",
			in:   security.PrivilegeEnabledByDefault | security.PrivilegeEnabled | security.PrivilegeRemoved | security.PrivilegeUsedForAccess,
			want: "EnabledByDefault|Enabled|Removed|UsedForAccess",
		},
		{name: "unknown bits", in: 0x40, want: "security.PrivilegeAttributes(0x40)"},
		{
			name: "known and unknown bits",
			in:   security.PrivilegeEnabled | 0x40,
			want: "security.PrivilegeAttributes(0x42)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.in.String(); got != tt.want {
				t.Errorf("%#x.String() = %q, want %q", uint32(tt.in), got, tt.want)
			}
		})
	}
}

func TestPrivilegeAttributesPredicates(t *testing.T) {
	tests := []struct {
		name             string
		in               security.PrivilegeAttributes
		enabledByDefault bool
		enabled          bool
		removed          bool
		usedForAccess    bool
	}{
		{
			name: "no flags",
			in:   0,
		},
		{
			name:             "enabled by default",
			in:               security.PrivilegeEnabledByDefault,
			enabledByDefault: true,
		},
		{
			name:    "enabled",
			in:      security.PrivilegeEnabled,
			enabled: true,
		},
		{
			name:    "removed",
			in:      security.PrivilegeRemoved,
			removed: true,
		},
		{
			name:          "used for access",
			in:            security.PrivilegeUsedForAccess,
			usedForAccess: true,
		},
		{
			name:             "enabled by default and enabled",
			in:               security.PrivilegeEnabledByDefault | security.PrivilegeEnabled,
			enabledByDefault: true,
			enabled:          true,
		},
		{
			name:             "enabled by default is not enabled",
			in:               security.PrivilegeEnabledByDefault,
			enabledByDefault: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.in.IsEnabledByDefault(); got != tt.enabledByDefault {
				t.Errorf("IsEnabledByDefault() = %v, want %v", got, tt.enabledByDefault)
			}
			if got := tt.in.IsEnabled(); got != tt.enabled {
				t.Errorf("IsEnabled() = %v, want %v", got, tt.enabled)
			}
			if got := tt.in.IsRemoved(); got != tt.removed {
				t.Errorf("IsRemoved() = %v, want %v", got, tt.removed)
			}
			if got := tt.in.IsUsedForAccess(); got != tt.usedForAccess {
				t.Errorf("IsUsedForAccess() = %v, want %v", got, tt.usedForAccess)
			}
		})
	}
}

func TestSIDAttributesString(t *testing.T) {
	tests := []struct {
		name string
		in   security.SIDAttributes
		want string
	}{
		{name: "no flags", in: 0, want: "0"},
		{name: "mandatory", in: security.SIDMandatory, want: "Mandatory"},
		{name: "logon id", in: security.SIDLogonID, want: "LogonID"},
		{
			name: "group of a user",
			in:   security.SIDMandatory | security.SIDEnabledByDefault | security.SIDEnabled,
			want: "Mandatory|EnabledByDefault|Enabled",
		},
		{name: "unknown bits", in: security.SIDAttributes(0x20000), want: "security.SIDAttributes(0x20000)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.in.String(); got != tt.want {
				t.Errorf("%#x.String() = %q, want %q", uint32(tt.in), got, tt.want)
			}
		})
	}
}

func TestJoinStatusString(t *testing.T) {
	tests := []struct {
		name string
		in   security.JoinStatus
		want string
	}{
		{name: "unknown", in: security.JoinStatusUnknown, want: "unknown"},
		{name: "unjoined", in: security.JoinStatusUnjoined, want: "unjoined"},
		{name: "workgroup", in: security.JoinStatusWorkgroup, want: "workgroup"},
		{name: "domain", in: security.JoinStatusDomain, want: "domain"},
		{name: "undefined value", in: security.JoinStatus(99), want: "JoinStatus(99)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.in.String(); got != tt.want {
				t.Errorf("%d.String() = %q, want %q", uint32(tt.in), got, tt.want)
			}
		})
	}
}
