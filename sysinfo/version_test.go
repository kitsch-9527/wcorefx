//go:build windows

package sysinfo_test

import (
	"testing"

	"github.com/kitsch-9527/wcorefx/sysinfo"
)

func TestVersionString(t *testing.T) {
	workstation := sysinfo.Workstation
	server := sysinfo.Server
	domainController := sysinfo.DomainController
	tests := []struct {
		name string
		in   sysinfo.Version
		want string
	}{
		{
			name: "Windows 11",
			in:   sysinfo.Version{Major: 10, Build: 22631, ProductType: workstation},
			want: "Windows 11",
		},
		{
			name: "Windows 11 21H2, the first build",
			in:   sysinfo.Version{Major: 10, Build: 22000, ProductType: workstation},
			want: "Windows 11",
		},
		{
			name: "Windows 10",
			in:   sysinfo.Version{Major: 10, Build: 19045, ProductType: workstation},
			want: "Windows 10",
		},
		{
			name: "Windows Server 2025",
			in:   sysinfo.Version{Major: 10, Build: 26100, ProductType: server},
			want: "Windows Server 2025",
		},
		{
			name: "Windows Server 2022",
			in:   sysinfo.Version{Major: 10, Build: 20348, ProductType: server},
			want: "Windows Server 2022",
		},
		{
			name: "Windows Server 2019",
			in:   sysinfo.Version{Major: 10, Build: 17763, ProductType: domainController},
			want: "Windows Server 2019",
		},
		{
			name: "Windows Server 2016",
			in:   sysinfo.Version{Major: 10, Build: 14393, ProductType: server},
			want: "Windows Server 2016",
		},
		{
			name: "Windows Server semi-annual release",
			in:   sysinfo.Version{Major: 10, Build: 17134, ProductType: server},
			want: "Windows Server 10.0 (build 17134)",
		},
		{
			name: "Windows 8.1 and Server 2012 R2",
			in:   sysinfo.Version{Major: 6, Minor: 3, ProductType: workstation},
			want: "Windows 8.1",
		},
		{
			name: "Windows Server 2012 R2",
			in:   sysinfo.Version{Major: 6, Minor: 3, ProductType: server},
			want: "Windows Server 2012 R2",
		},
		{
			name: "Windows 8",
			in:   sysinfo.Version{Major: 6, Minor: 2, ProductType: workstation},
			want: "Windows 8",
		},
		{
			name: "Windows 7",
			in:   sysinfo.Version{Major: 6, Minor: 1, Build: 7601, ProductType: workstation},
			want: "Windows 7",
		},
		{
			name: "Windows Server 2008 R2",
			in:   sysinfo.Version{Major: 6, Minor: 1, Build: 7601, ProductType: server},
			want: "Windows Server 2008 R2",
		},
		{
			name: "Windows Vista",
			in:   sysinfo.Version{Major: 6, ProductType: workstation},
			want: "Windows Vista",
		},
		{
			name: "Windows Server 2008",
			in:   sysinfo.Version{Major: 6, ProductType: server},
			want: "Windows Server 2008",
		},
		{
			name: "Windows Server 2003",
			in:   sysinfo.Version{Major: 5, Minor: 2, ProductType: server},
			want: "Windows Server 2003",
		},
		{
			name: "Windows XP",
			in:   sysinfo.Version{Major: 5, Minor: 1, Build: 2600, ProductType: workstation},
			want: "Windows XP",
		},
		{
			name: "Windows 2000",
			in:   sysinfo.Version{Major: 5, ProductType: workstation},
			want: "Windows 2000",
		},
		{
			name: "unknown version",
			in:   sysinfo.Version{Major: 7, Minor: 1, Build: 42, ProductType: workstation},
			want: "Windows 7.1 (build 42)",
		},
		{
			name: "unknown server version",
			in:   sysinfo.Version{Major: 7, Minor: 1, Build: 42, ProductType: server},
			want: "Windows Server 7.1 (build 42)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.in.String(); got != tt.want {
				t.Errorf("%+v.String() = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestVersionRelease(t *testing.T) {
	tests := []struct {
		name  string
		build uint32
		want  string
	}{
		{name: "first Windows 10 build", build: 10240, want: "1507"},
		{name: "last Windows 10 build", build: 19045, want: "22H2"},
		{name: "Windows 11 23H2", build: 22631, want: "23H2"},
		{name: "Windows 11 25H2", build: 26200, want: "25H2"},
		{name: "unknown build", build: 99999, want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := sysinfo.Version{Build: tt.build}
			if got := v.Release(); got != tt.want {
				t.Errorf("Version{Build: %d}.Release() = %q, want %q", tt.build, got, tt.want)
			}
		})
	}
}

func TestVersionAtLeast(t *testing.T) {
	in := sysinfo.Version{Major: 10, Minor: 0, Build: 19045}
	tests := []struct {
		name                string
		major, minor, build uint32
		want                bool
	}{
		{name: "same version", major: 10, build: 19045, want: true},
		{name: "earlier build", major: 10, build: 10240, want: true},
		{name: "later build", major: 10, build: 22000, want: false},
		{name: "earlier minor version", major: 6, minor: 3, build: 9600, want: true},
		{name: "later major version", major: 11, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := in.AtLeast(tt.major, tt.minor, tt.build); got != tt.want {
				t.Errorf("%+v.AtLeast(%d, %d, %d) = %v, want %v", in, tt.major, tt.minor, tt.build, got, tt.want)
			}
		})
	}
}

func TestProductTypeString(t *testing.T) {
	tests := []struct {
		name string
		in   sysinfo.ProductType
		want string
	}{
		{name: "workstation", in: sysinfo.Workstation, want: "workstation"},
		{name: "domain controller", in: sysinfo.DomainController, want: "domain controller"},
		{name: "server", in: sysinfo.Server, want: "server"},
		{name: "undefined value", in: sysinfo.ProductType(0), want: "ProductType(0)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.in.String(); got != tt.want {
				t.Errorf("%d.String() = %q, want %q", uint8(tt.in), got, tt.want)
			}
		})
	}
}

func TestArchitectureString(t *testing.T) {
	tests := []struct {
		name string
		in   sysinfo.Architecture
		want string
	}{
		{name: "x86", in: sysinfo.Intel, want: "386"},
		{name: "ARM", in: sysinfo.ARM, want: "arm"},
		{name: "Itanium", in: sysinfo.IA64, want: "ia64"},
		{name: "x86-64", in: sysinfo.AMD64, want: "amd64"},
		{name: "ARM64", in: sysinfo.ARM64, want: "arm64"},
		{name: "undefined value", in: sysinfo.Architecture(0xffff), want: "Architecture(65535)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.in.String(); got != tt.want {
				t.Errorf("%d.String() = %q, want %q", uint16(tt.in), got, tt.want)
			}
		})
	}
}

func TestDriveTypeString(t *testing.T) {
	tests := []struct {
		name string
		in   sysinfo.DriveType
		want string
	}{
		{name: "unknown", in: sysinfo.DriveUnknown, want: "unknown"},
		{name: "no root directory", in: sysinfo.DriveNoRootDirectory, want: "no root directory"},
		{name: "removable", in: sysinfo.DriveRemovable, want: "removable"},
		{name: "fixed", in: sysinfo.DriveFixed, want: "fixed"},
		{name: "remote", in: sysinfo.DriveRemote, want: "remote"},
		{name: "CD-ROM", in: sysinfo.DriveCDROM, want: "CD-ROM"},
		{name: "RAM disk", in: sysinfo.DriveRAMDisk, want: "RAM disk"},
		{name: "undefined value", in: sysinfo.DriveType(7), want: "DriveType(7)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.in.String(); got != tt.want {
				t.Errorf("%d.String() = %q, want %q", uint32(tt.in), got, tt.want)
			}
		})
	}
}
