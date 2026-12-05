//go:build windows

// 386scan — 386 编译产物，演示从 32-bit WoW64 进程获取 64 位系统信息
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
	"github.com/kitsch-9527/wcorefx/process"
	"github.com/kitsch-9527/wcorefx/process/memscan"
	"golang.org/x/sys/windows"
)

func main() {
	pid := flag.Int("pid", 0, "target PID to scan (0 = scan all)")
	flag.Parse()

	fmt.Printf("=== 386 Process Scanner ===\n")
	fmt.Printf("Arch: %s/%s\n", runtime.GOARCH, runtime.GOOS)
	fmt.Printf("WoW64: %v\n", isWow64())
	fmt.Printf("Time: %s\n\n", time.Now().Format(time.RFC3339))

	if *pid > 0 {
		scanProcess(uint32(*pid))
	} else {
		procs, err := process.List()
		if err != nil {
			fmt.Fprintf(os.Stderr, "List processes failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("Total processes: %d\n\n", len(procs))

		fmt.Printf("%-8s %-6s %-6s %s\n", "PID", "Bits", "PPID", "Name")
		fmt.Println(strings.Repeat("-", 66))
		for _, p := range procs {
			bitness := getBitness(p.ProcessID)
			ppid := process.ParentID(p.ProcessID)
			name := windows.UTF16ToString(p.ExeFile[:])
			fmt.Printf("%-8d %-6s %-6d %s\n", p.ProcessID, bitness, ppid, name)
		}
		fmt.Println()

		for _, p := range procs {
			name := windows.UTF16ToString(p.ExeFile[:])
			if strings.EqualFold(name, "explorer.exe") {
				fmt.Printf("=== Deep scan: %s (PID %d) ===\n", name, p.ProcessID)
				scanProcess(p.ProcessID)
				break
			}
		}
	}
}

func getBitness(pid uint32) string {
	if pid == 0 || pid == 4 {
		return "native"
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "?"
	}
	defer windows.CloseHandle(h)

	var wow64 uintptr
	err = windows.NtQueryInformationProcess(
		h,
		windows.ProcessWow64Information,
		unsafe.Pointer(&wow64),
		uint32(unsafe.Sizeof(wow64)),
		nil,
	)
	if err != nil {
		return "?"
	}
	if wow64 != 0 {
		return "32bit"
	}
	return "64bit"
}

func scanProcess(pid uint32) {
	fmt.Printf("\n--- Basic Info ---\n")

	mods, err := process.Modules(pid)
	if err == nil {
		fmt.Printf("Modules: %d\n", len(mods))
		for _, m := range mods {
			lower := strings.ToLower(m.Name)
			if strings.Contains(lower, "ntdll") ||
				strings.Contains(lower, "kernel32") ||
				strings.Contains(lower, "kernelbase") {
				fmt.Printf("  %-30s base=0x%X size=%d\n", m.Name, m.Base, m.Size)
			}
		}
	} else {
		fmt.Printf("Modules: %v\n", err)
	}

	cmdline, err := process.CommandLine(pid)
	if err == nil {
		fmt.Printf("CmdLine: %s\n", cmdline)
	} else {
		fmt.Printf("CmdLine: %v\n", err)
	}

	fmt.Printf("\n--- Memory Regions (first 15) ---\n")
	regionCount := 0
	err = memscan.ScanRegions(pid, func(r memscan.MemoryRegion) (bool, error) {
		if regionCount < 15 {
			prot := memscan.Protect(r.Protect)
			flags := ""
			if prot.HasExecute() {
				flags += "X"
			}
			if prot.HasWrite() {
				flags += "W"
			}
			fmt.Printf("  0x%X size=%-8d flags=%-3s state=0x%X\n",
				r.BaseAddress, r.RegionSize, flags, r.State)
		}
		regionCount++
		return true, nil
	})
	if err != nil {
		fmt.Printf("ScanRegions: %v\n", err)
	} else {
		fmt.Printf("Total regions: %d\n", regionCount)
	}

	fmt.Printf("\n--- Anomaly Detection ---\n")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	scanner, err := memscan.NewProcessScanner(ctx, pid)
	if err != nil {
		fmt.Printf("NewProcessScanner: %v\n", err)
		return
	}
	defer scanner.Close()

	issues, _ := scanner.AuditPermissions(ctx)
	fmt.Printf("Permission issues: %d\n", len(issues))
	for i, iss := range issues {
		if i >= 3 {
			break
		}
		fmt.Printf("  [%s] 0x%X %s\n", iss.Severity, iss.BaseAddress, iss.IssueType)
	}

	hooks, err := scanner.DetectHooks(ctx)
	if err == nil {
		fmt.Printf("Hooks: %d\n", len(hooks))
		for i, hk := range hooks {
			if i >= 3 {
				break
			}
			fmt.Printf("  [%s] %s!%s -> 0x%X\n", hk.Severity, hk.ModuleName, hk.FunctionName, hk.HookTarget)
		}
	} else {
		fmt.Printf("DetectHooks: %v\n", err)
	}

	shellcode, err := scanner.DetectShellcode(ctx)
	if err == nil {
		fmt.Printf("Shellcode regions: %d\n", len(shellcode))
		for i, sc := range shellcode {
			if i >= 3 {
				break
			}
			fmt.Printf("  [%s] 0x%X entropy=%.2f reason=%s\n",
				sc.Severity, sc.BaseAddress, sc.Entropy, sc.Reason)
		}
	} else {
		fmt.Printf("DetectShellcode: %v\n", err)
	}

	fmt.Printf("\n--- WoW64 Context ---\n")
	fmt.Printf("Running as: native 64-bit (this is a 386 test under WoW64)\n")
	fmt.Printf("Target PID %d: modules/memory resolved via WoW64 API\n", pid)
	fmt.Printf("64-bit addresses: NtWow64ReadVirtualMemory64 supports >4GB reads\n")
}

func isWow64() bool {
	p := winapi.NewProc("kernel32.dll", "IsWow64Process")
	var wow64 uint32
	err := p.Call(uintptr(^uint32(0)), uintptr(unsafe.Pointer(&wow64)))
	if err != nil {
		return false
	}
	return wow64 != 0
}
