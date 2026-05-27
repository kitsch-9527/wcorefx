//go:build windows && 386

package directsys

// getTEB64 returns the 64-bit TEB address stored in R12 (WoW64).
func getTEB64() uint64

// X64Call6 calls a 64-bit function from 32-bit mode via Heaven's Gate.
// funcAddr: 64-bit function address
// a1..a6: arguments (passed as rcx, rdx, r8, r9, [rsp+32], [rsp+40] in x64 calling convention)
func X64Call6(funcAddr uint64, a1, a2, a3, a4, a5, a6 uint64) uint64
