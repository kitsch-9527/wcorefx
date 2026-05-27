//go:build (windows && amd64) || (windows && arm64)

// Plan 9 assembly (Go assembler) — direct Windows syscalls via SYSCALL instruction.
// Bypasses kernel32 and ntdll user-mode code.
//
// Only syscalls with ≤4 parameters use direct SYSCALL. Multi-arg syscalls
// (NtQueryVirtualMemory, NtReadVirtualMemory) go through ntdll function
// pointers in directsys.go since the stack-based argument passing in the
// Plan 9 assembler is fragile on modern Windows versions.
//
// Syscall numbers are resolved once at init by reading ntdll's stub functions.

#include "textflag.h"

// func NtOpenProcess(handlePtr unsafe.Pointer, access uint32, objAttr unsafe.Pointer, clientId unsafe.Pointer) int32
TEXT ·NtOpenProcess(SB), $0-36
	MOVQ	handlePtr+0(FP), R10
	MOVQ	R10, CX
	MOVL	access+8(FP), DX
	MOVQ	objAttr+16(FP), R8
	MOVQ	clientId+24(FP), R9
	MOVQ	·ntOpenProcessCallno(SB), AX
	SYSCALL
	MOVL	AX, ret+32(FP)
	RET

// func NtClose(handle uintptr) int32
TEXT ·NtClose(SB), $0-12
	MOVQ	handle+0(FP), R10
	MOVQ	R10, CX
	MOVQ	·ntCloseCallno(SB), AX
	SYSCALL
	MOVL	AX, ret+8(FP)
	RET
