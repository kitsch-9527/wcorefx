//go:build windows && 386

#include "textflag.h"

// getTEB64 returns the 64-bit TEB address (R12 from WoW64 context).
// Uses Heaven's Gate to enter x64 long mode, reads R12, and returns
// to 32-bit compat mode via CET-safe jmp far [rsp].
//
// CET SAFETY: The x64→32-bit return uses jmp far [rsp] (FF /5) which
// does NOT interact with the CET shadow stack. This avoids the #CP
// exception caused by the traditional call $+5; add [rsp],N; retf pattern.
TEXT ·getTEB64(SB), $0-8
	MOVL	SP, DX
	LEAL	ret_lo+0(FP), CX

	// ---- Enter x64 long mode ----
	// Push: [0 (placeholder)] [CX (retbuf)] [0x33 (x64 CS)]
	BYTE $0x6A; BYTE $0x00; BYTE $0x51
	BYTE $0x6A; BYTE $0x33
	// call $+5; add [esp],5; retf → far jump to x64
	// (32-bit mode — CET does NOT apply here)
	BYTE $0xE8; BYTE $0x00; BYTE $0x00; BYTE $0x00; BYTE $0x00
	BYTE $0x83; BYTE $0x04; BYTE $0x24; BYTE $0x05
	BYTE $0xCB

	// ---- x64 long mode ----
	BYTE $0x5F               // pop rdi  — retbuf addr from CX (upper 32 bits = 0)
	BYTE $0x41; BYTE $0x54   // push r12 — save 64-bit TEB pointer
	BYTE $0x58               // pop rax  — RAX = TEB pointer
	BYTE $0x48; BYTE $0x89; BYTE $0x07  // mov [rdi], rax — store TEB to retbuf

	// ---- CET-safe return to 32-bit compat mode ----
	// Uses jmp far [rsp] which reads [RIP=8bytes][CS=2bytes] from memory
	// without touching the CET shadow stack.
	BYTE $0xE8; BYTE $0x00; BYTE $0x00; BYTE $0x00; BYTE $0x00  // call $+5 — pushes RIP to data+shadow stacks
	BYTE $0x58                      // pop rax — RAX = RIP of this instruction
	BYTE $0x83; BYTE $0xC0; BYTE $0x0B  // add eax, 11 — RAX += 11 → points past 4-byte jmp far [rsp]
	BYTE $0x6A; BYTE $0x23          // push 0x23 (32-bit CS selector) — data stack only
	BYTE $0x50                      // push rax (return RIP) — data stack only
	BYTE $0x48; BYTE $0xFF; BYTE $0x2C; BYTE $0x24  // jmp far [rsp] — CET-safe! No shadow stack check.

	// ---- Back in 32-bit mode ----
	MOVL	DX, SP
	MOVL	ret_lo+0(FP), AX; MOVL AX, ret_lo+0(FP)
	MOVL	ret_hi+4(FP), AX; MOVL AX, ret_hi+4(FP)
	RET

// X64Call6 calls a 64-bit function from 32-bit mode via Heaven's Gate.
//
//	funcAddr: 64-bit function address
//	a1..a6: arguments passed using x64 calling convention:
//	  a1→rcx, a2→rdx, a3→r8, a4→r9, a5→[rsp+32], a6→[rsp+40]
//
// CET SAFETY: Same as getTEB64 — uses jmp far [rsp] for return.
TEXT ·X64Call6(SB), $0-64
	MOVL	SP, BP
	LEAL	ret_lo+56(FP), BX
	ANDL	$0xFFFFFFF0, SP

	// Push 6 args as 64-bit values (hi dword first, so x64 pop reads correctly)
	MOVL	a6_hi+52(FP), AX; BYTE $0x50
	MOVL	a6_lo+48(FP), AX; BYTE $0x50
	MOVL	a5_hi+44(FP), AX; BYTE $0x50
	MOVL	a5_lo+40(FP), AX; BYTE $0x50
	MOVL	funcAddr_hi+4(FP), AX; BYTE $0x50
	MOVL	funcAddr_lo+0(FP), AX; BYTE $0x50
	MOVL	a4_hi+36(FP), AX; BYTE $0x50
	MOVL	a4_lo+32(FP), AX; BYTE $0x50
	MOVL	a3_hi+28(FP), AX; BYTE $0x50
	MOVL	a3_lo+24(FP), AX; BYTE $0x50
	MOVL	a2_hi+20(FP), AX; BYTE $0x50
	MOVL	a2_lo+16(FP), AX; BYTE $0x50
	MOVL	a1_hi+12(FP), AX; BYTE $0x50
	MOVL	a1_lo+8(FP), AX; BYTE $0x50

	// Push retbuf ptr + placeholder for x64 mode
	BYTE $0x6A; BYTE $0x00; BYTE $0x53    // push 0; push BX (retbuf ptr = BX)

	// ---- Enter x64 long mode ----
	BYTE $0x6A; BYTE $0x33                 // push 0x33 (x64 CS)
	BYTE $0xE8; BYTE $0x00; BYTE $0x00; BYTE $0x00; BYTE $0x00  // call $+5
	BYTE $0x83; BYTE $0x04; BYTE $0x24; BYTE $0x05  // add [esp],5
	BYTE $0xCB                              // retf → x64

	// ---- x64 long mode ----
	// Pop args (each 32-bit push pair → 64-bit value via natural alignment)
	BYTE $0x41; BYTE $0x5C; BYTE $0x59; BYTE $0x5A  // pop r12(retbuf), rcx(a1), rdx(a2)
	BYTE $0x41; BYTE $0x58; BYTE $0x41; BYTE $0x59  // pop r8(a3), r9(a4)
	BYTE $0x41; BYTE $0x5F                            // pop r15(funcAddr)

	// Allocate shadow space (a5 and a6 are at [RSP+32], [RSP+40])
	BYTE $0x48; BYTE $0x83; BYTE $0xEC; BYTE $0x20   // sub rsp, 32

	// Call the target function
	BYTE $0x41; BYTE $0xFF; BYTE $0xD7                // call r15

	// Store return value to retbuf via r12
	BYTE $0x49; BYTE $0x89; BYTE $0x04; BYTE $0x24    // mov [r12], rax

	// Deallocate shadow space
	BYTE $0x48; BYTE $0x83; BYTE $0xC4; BYTE $0x20    // add rsp, 32

	// ---- CET-safe return to 32-bit compat mode ----
	BYTE $0xE8; BYTE $0x00; BYTE $0x00; BYTE $0x00; BYTE $0x00  // call $+5
	BYTE $0x58                      // pop rax
	BYTE $0x83; BYTE $0xC0; BYTE $0x0B  // add eax, 11
	BYTE $0x6A; BYTE $0x23          // push 0x23 (32-bit CS)
	BYTE $0x50                      // push rax (return RIP)
	BYTE $0x48; BYTE $0xFF; BYTE $0x2C; BYTE $0x24  // jmp far [rsp] — CET-safe!

	// ---- Back in 32-bit mode ----
	MOVL	BP, SP
	MOVL	ret_lo+56(FP), AX; MOVL AX, ret_lo+56(FP)
	MOVL	ret_hi+60(FP), AX; MOVL AX, ret_hi+60(FP)
	RET
