//go:build windows && !386

package process

import "fmt"

// modules64 is a no-op stub on amd64: EnumProcessModulesEx works natively,
// so the 64-bit PEB walker is only needed on 386 builds.
func modules64(pid uint32) ([]ModuleInfo, error) {
	return nil, fmt.Errorf("modules64 not available on amd64")
}
