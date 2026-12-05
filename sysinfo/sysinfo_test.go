//go:build windows

package sysinfo_test

import (
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/sysinfo"
	"golang.org/x/sys/windows"
)

// wtsActive is the state of a session in which a user is logged on.
const wtsActive = 0 // WTS_ACTIVE

// epoch2000 is later than the boot time of any system that runs these tests.
var epoch2000 = time.Date(2000, time.January, 1, 0, 0, 0, 0, time.UTC)

func TestOSVersion(t *testing.T) {
	version, err := sysinfo.OSVersion()
	if err != nil {
		t.Fatalf("OSVersion: %v", err)
	}
	if !version.AtLeast(5, 0, 2195) {
		t.Errorf("OSVersion() = %v, want Windows 2000 or later", version)
	}
	switch version.ProductType {
	case sysinfo.Workstation, sysinfo.DomainController, sysinfo.Server:
	default:
		t.Errorf("OSVersion() reported the product type %v", version.ProductType)
	}
	if !strings.HasPrefix(version.String(), "Windows") {
		t.Errorf("%+v.String() = %q, want a name that starts with Windows", version, version.String())
	}
}

func TestIs64Bit(t *testing.T) {
	// A 64-bit process runs on a 64-bit system, also when it runs under
	// emulation.
	if (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64") && !sysinfo.Is64Bit() {
		t.Errorf("Is64Bit() = false although the process is a 64-bit %s process", runtime.GOARCH)
	}
}

func TestCPU(t *testing.T) {
	cpu, err := sysinfo.CPU()
	if err != nil {
		t.Fatalf("CPU: %v", err)
	}
	if cpu.Model == "" || cpu.Vendor == "" {
		t.Errorf("CPU() = %+v, want a model and a vendor", cpu)
	}
	if cpu.LogicalProcessors < 1 || cpu.Cores < 1 || cpu.Cores > cpu.LogicalProcessors {
		t.Errorf("CPU() reported %d cores and %d logical processors", cpu.Cores, cpu.LogicalProcessors)
	}
	if cpu.Architecture != sysinfo.CPUArchitecture() {
		t.Errorf("CPU().Architecture = %v, want %v", cpu.Architecture, sysinfo.CPUArchitecture())
	}
}

func TestSystemTimes(t *testing.T) {
	times, err := sysinfo.SystemTimes()
	if err != nil {
		t.Fatalf("SystemTimes: %v", err)
	}
	if times.Idle <= 0 || times.User <= 0 || times.System <= 0 {
		t.Errorf("SystemTimes() = %+v, want a positive duration in every state", times)
	}
}

func TestMemory(t *testing.T) {
	memory, err := sysinfo.Memory()
	if err != nil {
		t.Fatalf("Memory: %v", err)
	}
	if memory.Total == 0 || memory.Available > memory.Total {
		t.Errorf("Memory() reported %d of %d bytes available", memory.Available, memory.Total)
	}
	if memory.Load > 100 {
		t.Errorf("Memory() reported a load of %d percent", memory.Load)
	}
	if memory.CommitLimit == 0 || memory.CommitTotal > memory.CommitLimit {
		t.Errorf("Memory() reported a commit charge of %d of %d bytes", memory.CommitTotal, memory.CommitLimit)
	}
}

func TestSwap(t *testing.T) {
	swap, err := sysinfo.Swap()
	if err != nil {
		t.Fatalf("Swap: %v", err)
	}
	if swap.Used > swap.Total || swap.Total != swap.Used+swap.Free {
		t.Errorf("Swap() = %+v, want used plus free to equal total", swap)
	}
	if swap.Total > 0 {
		want := float64(swap.Used) / float64(swap.Total) * 100
		if math.Abs(swap.UsedPercent-want) > 1e-9 {
			t.Errorf("Swap().UsedPercent = %v, want %v", swap.UsedPercent, want)
		}
	}
}

func TestUptime(t *testing.T) {
	uptime, err := sysinfo.Uptime()
	if err != nil {
		t.Fatalf("Uptime: %v", err)
	}
	if uptime <= 0 || time.Now().Add(-uptime).Before(epoch2000) {
		t.Errorf("Uptime() = %v", uptime)
	}
}

func TestBootTime(t *testing.T) {
	bootTime, err := sysinfo.BootTime()
	if err != nil {
		t.Fatalf("BootTime: %v", err)
	}
	now := time.Now()
	if bootTime.After(now) || bootTime.Before(epoch2000) {
		t.Errorf("BootTime() = %v", bootTime)
	}

	uptime, err := sysinfo.Uptime()
	if err != nil {
		t.Fatalf("Uptime: %v", err)
	}
	if difference := now.Sub(bootTime) - uptime; difference > 5*time.Second || difference < -5*time.Second {
		t.Errorf("time since BootTime() differs from Uptime() by %v", difference)
	}
}

func TestHost(t *testing.T) {
	host, err := sysinfo.Host()
	if err != nil {
		t.Fatalf("Host: %v", err)
	}
	if !strings.HasPrefix(host.Product, "Windows") {
		t.Errorf("Host().Product = %q", host.Product)
	}
	// Since Windows 10 1607 the registry names the feature update or
	// carries the identifier of the release.
	if host.Version.Build >= 14393 && host.DisplayVersion == "" {
		t.Error("Host().DisplayVersion is empty")
	}
	if host.MachineID == "" {
		t.Error("Host().MachineID is empty")
	}
	if host.Architecture != sysinfo.CPUArchitecture() {
		t.Errorf("Host().Architecture = %v, want %v", host.Architecture, sysinfo.CPUArchitecture())
	}
	if host.BootTime.After(time.Now()) {
		t.Errorf("Host().BootTime = %v, want a time in the past", host.BootTime)
	}

	version, err := sysinfo.OSVersion()
	if err != nil {
		t.Fatalf("OSVersion: %v", err)
	}
	if !reflect.DeepEqual(host.Version, version) {
		t.Errorf("Host().Version = %+v, want %+v", host.Version, version)
	}
}

func TestNetBIOSName(t *testing.T) {
	name, err := sysinfo.NetBIOSName()
	if err != nil {
		t.Fatalf("NetBIOSName: %v", err)
	}
	if name == "" || len([]rune(name)) > 15 {
		t.Errorf("NetBIOSName() = %q, want at most 15 characters", name)
	}
	if len([]rune(name)) < 15 {
		// A computer name that fits into 15 characters is also the host
		// name, up to the case.
		hostname, err := os.Hostname()
		if err != nil {
			t.Fatalf("os.Hostname: %v", err)
		}
		if !strings.EqualFold(name, hostname) {
			t.Errorf("NetBIOSName() = %q, want %q", name, hostname)
		}
	}
}

func TestUserName(t *testing.T) {
	user, err := sysinfo.UserName()
	if err != nil {
		t.Fatalf("UserName: %v", err)
	}
	domain, name, found := strings.Cut(user, `\`)
	if !found || domain == "" || name == "" {
		t.Errorf("UserName() = %q, want DOMAIN\\user", user)
	}
}

func TestSessionUserName(t *testing.T) {
	var sessions *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &sessions, &count); err != nil {
		t.Fatalf("WTSEnumerateSessions: %v", err)
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(sessions)))

	var sessionID uint32
	var active bool
	for _, session := range unsafe.Slice(sessions, count) {
		if session.State == wtsActive {
			sessionID, active = session.SessionID, true
			break
		}
	}
	if !active {
		t.Skip("no session has a user logged on")
	}

	name, err := sysinfo.SessionUserName(sessionID)
	if err != nil {
		t.Fatalf("SessionUserName(%d): %v", sessionID, err)
	}
	if name == "" {
		t.Errorf("SessionUserName(%d) returned an empty name", sessionID)
	}
}

func TestDirectories(t *testing.T) {
	windowsDir, err := sysinfo.WindowsDirectory()
	if err != nil {
		t.Fatalf("WindowsDirectory: %v", err)
	}
	if systemRoot := os.Getenv("SystemRoot"); systemRoot != "" && !strings.EqualFold(windowsDir, systemRoot) {
		t.Errorf("WindowsDirectory() = %q, want %q", windowsDir, systemRoot)
	}

	system32, err := sysinfo.System32Directory()
	if err != nil {
		t.Fatalf("System32Directory: %v", err)
	}
	if want := filepath.Join(windowsDir, "System32"); !strings.EqualFold(system32, want) {
		t.Errorf("System32Directory() = %q, want %q", system32, want)
	}

	if !sysinfo.Is64Bit() {
		t.Skip("SysWOW64Directory needs 64-bit Windows")
	}
	syswow64, err := sysinfo.SysWOW64Directory()
	if err != nil {
		t.Fatalf("SysWOW64Directory: %v", err)
	}
	if want := filepath.Join(windowsDir, "SysWOW64"); !strings.EqualFold(syswow64, want) {
		t.Errorf("SysWOW64Directory() = %q, want %q", syswow64, want)
	}
}

func TestDrives(t *testing.T) {
	drives, err := sysinfo.Drives()
	if err != nil {
		t.Fatalf("Drives: %v", err)
	}
	if len(drives) == 0 {
		t.Fatal("Drives() returned no drives")
	}
	for _, drive := range drives {
		if !strings.HasSuffix(drive.Root, `\`) || drive.FreeBytes > drive.TotalBytes {
			t.Errorf("Drives() returned %+v", drive)
		}
	}

	// Windows is installed on a fixed drive.
	system32, err := sysinfo.System32Directory()
	if err != nil {
		t.Fatalf("System32Directory: %v", err)
	}
	volume := filepath.VolumeName(system32)
	var found bool
	for _, drive := range drives {
		if strings.EqualFold(drive.Root, volume+`\`) {
			found = true
			if drive.Type != sysinfo.DriveFixed || drive.TotalBytes == 0 {
				t.Errorf("the drive %s is %+v, want a fixed drive with a size", drive.Root, drive)
			}
		}
	}
	if !found {
		t.Errorf("Drives() does not list the drive %s of the system directory", volume)
	}
}

func TestLocaleName(t *testing.T) {
	name, err := sysinfo.LocaleName()
	if err != nil {
		t.Fatalf("LocaleName: %v", err)
	}
	if len(name) < 2 {
		t.Errorf("LocaleName() = %q", name)
	}
}
