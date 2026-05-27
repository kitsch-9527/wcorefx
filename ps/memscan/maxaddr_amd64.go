//go:build (windows && amd64) || (windows && arm64)

package memscan

const defaultMaxAddr uintptr = 0x7FFFFFFF0000
