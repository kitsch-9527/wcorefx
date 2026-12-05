// Command sysinfo prints a summary of the Windows system it runs on.
//
//	go run github.com/kitsch-9527/wcorefx/examples/sysinfo
//
// Command sysinfo prints the version, the processor, the memory and the
// host of Windows.
package main

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/kitsch-9527/wcorefx/sysinfo"
)

func main() {
	version, err := sysinfo.OSVersion()
	check(err)
	cpu, err := sysinfo.CPU()
	check(err)
	memory, err := sysinfo.Memory()
	check(err)
	user, err := sysinfo.UserName()
	check(err)
	bootTime, err := sysinfo.BootTime()
	check(err)
	hostname, err := os.Hostname()
	check(err)

	fmt.Printf("Windows   %s\n", windowsName(version))
	fmt.Printf("CPU       %s, %d cores, %d logical processors\n", cpu.Model, cpu.Cores, cpu.LogicalProcessors)
	fmt.Printf("Memory    %.1f of %.1f GiB in use\n", gib(memory.Total-memory.Available), gib(memory.Total))
	fmt.Printf("Computer  %s\n", hostname)
	fmt.Printf("User      %s\n", user)
	fmt.Printf("Uptime    %s\n", time.Since(bootTime).Round(time.Second))
}

// windowsName returns the name of the Windows version, followed by the name
// of its feature update where it has one, and the build number.
func windowsName(version sysinfo.Version) string {
	name := version.String()
	if release := version.Release(); release != "" {
		name += " " + release
	}
	return fmt.Sprintf("%s (build %d)", name, version.Build)
}

// gib converts a size in bytes to gibibytes.
func gib(bytes uint64) float64 {
	return float64(bytes) / (1 << 30)
}

// check exits the program when err reports a failure.
func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
