// Command sysinfo prints a summary of the Windows system it runs on.
//
//	go run github.com/kitsch-9527/wcorefx/examples/sysinfo
package main

import (
	"fmt"
	"log"
	"time"

	"github.com/kitsch-9527/wcorefx/sysinfo"
)

func main() {
	mem, err := sysinfo.Memory()
	if err != nil {
		log.Fatal(err)
	}
	cpu, err := sysinfo.CPUModel()
	if err != nil {
		log.Fatal(err)
	}
	host, err := sysinfo.HostName()
	if err != nil {
		log.Fatal(err)
	}
	user, err := sysinfo.UserName()
	if err != nil {
		log.Fatal(err)
	}

	arch := "32-bit"
	if sysinfo.Is64() {
		arch = "64-bit"
	}
	fmt.Printf("Windows   %s (build %d), %s\n", sysinfo.VersionInfo(), sysinfo.BuildNumber(), arch)
	fmt.Printf("Release   %s\n", sysinfo.ReleaseID())
	fmt.Printf("Host      %s\n", host)
	fmt.Printf("User      %s\n", user)
	fmt.Printf("CPU       %s, %d logical processors\n", cpu, sysinfo.LogicalCPUCount())
	fmt.Printf("Memory    %.1f of %.1f GiB in use\n", gib(mem.UsedPhysical), gib(mem.TotalPhysical))
	fmt.Printf("Uptime    %s\n", time.Since(sysinfo.StartupTime()).Round(time.Second))
}

// gib converts a byte count to gibibytes for display.
func gib(bytes uint64) float64 {
	return float64(bytes) / (1 << 30)
}
