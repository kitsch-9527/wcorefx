//go:build windows

package process

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/windows"
)

// Environment returns the environment variables for the given process as a
// slice of "KEY=VALUE" strings.
func Environment(pid uint32) ([]string, error) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return nil, fmt.Errorf("OpenProcess failed: %w", err)
	}
	defer windows.CloseHandle(h)

	is32Bit := Is32BitProcess(h)

	var envAddr uint64
	if is32Bit {
		params, err := getUserProcessParams32(h)
		if err != nil {
			return nil, fmt.Errorf("getUserProcessParams32 failed: %w", err)
		}
		envAddr = uint64(params.EnvironmentAddress)
	} else {
		params, err := getUserProcessParams64(h)
		if err != nil {
			return nil, fmt.Errorf("getUserProcessParams64 failed: %w", err)
		}
		envAddr = params.EnvironmentAddress
	}

	if envAddr == 0 {
		return nil, fmt.Errorf("environment address is 0")
	}

	// Read environment block in chunks until we find the double-null terminator.
	const chunkSize = 4096
	const maxEnvSize = 256 * 1024

	var envData []byte
	done := false
	for offset := uint(0); offset < maxEnvSize && !done; offset += chunkSize {
		buf := readProcessMemory(syscall.Handle(h), is32Bit, envAddr+uint64(offset), chunkSize)
		if buf == nil {
			break
		}
		envData = append(envData, buf...)

		// Scan backwards from end for double-null terminator (4 zero bytes).
		// Start scanning from the end to find the double-null earliest.
		if len(envData) >= 4 {
			for j := len(envData) - 1; j >= 3; j-- {
				if envData[j] == 0 && envData[j-1] == 0 && envData[j-2] == 0 && envData[j-3] == 0 {
					envData = envData[:j+1]
					done = true
					break
				}
			}
		}
	}

	if len(envData) < 4 {
		return nil, fmt.Errorf("failed to read environment block")
	}

	return parseEnvironmentBlock(envData), nil
}

// parseEnvironmentBlock parses a UTF-16 LE environment block into []string entries.
// The block is a sequence of null-terminated UTF-16 strings ("KEY=VALUE\0"),
// terminated by an additional null character (double null = 4 zero bytes total).
func parseEnvironmentBlock(data []byte) []string {
	var result []string
	var current []uint16

	for i := 0; i < len(data)-1; i += 2 {
		u := uint16(data[i]) | uint16(data[i+1])<<8
		if u == 0 {
			if len(current) > 0 {
				result = append(result, windows.UTF16ToString(current))
				current = nil
			}
			// Check if the next word is also 0 (end of block)
			if i+3 < len(data) {
				next := uint16(data[i+2]) | uint16(data[i+3])<<8
				if next == 0 {
					break
				}
			}
		} else {
			current = append(current, u)
		}
	}

	// In case we drained data without hitting a double null, flush remaining.
	if len(current) > 0 {
		result = append(result, windows.UTF16ToString(current))
	}

	return result
}
