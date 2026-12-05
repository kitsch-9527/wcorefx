//go:build windows

package memscan

import "testing"

func TestMatchHookAMD64(t *testing.T) {
	tests := []struct {
		name       string
		code       []byte
		address    uint64
		wantType   HookType
		wantTarget uint64
		wantMatch  bool
	}{
		{
			name:       "a jump with a positive offset",
			code:       []byte{0xe9, 0x00, 0x01, 0x00, 0x00},
			address:    0x1000,
			wantType:   HookJump,
			wantTarget: 0x1105,
			wantMatch:  true,
		},
		{
			name:       "a call with a negative offset",
			code:       []byte{0xe8, 0xf6, 0xff, 0xff, 0xff},
			address:    0x1000,
			wantType:   HookCall,
			wantTarget: 0x0ffb,
			wantMatch:  true,
		},
		{
			name:       "a jump to a pointer behind the instruction",
			code:       []byte{0xff, 0x25, 0x78, 0x00, 0x00, 0x00},
			address:    0x1000,
			wantType:   HookJumpIndirect,
			wantTarget: 0x107e,
			wantMatch:  true,
		},
		{
			name:       "a jump through rax",
			code:       []byte{0x48, 0xb8, 0xcd, 0xab, 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0xff, 0xe0},
			address:    0x1000,
			wantType:   HookMoveJump,
			wantTarget: 0x12345678abcd,
			wantMatch:  true,
		},
		{
			name:       "a jump through r11",
			code:       []byte{0x49, 0xbb, 0xcd, 0xab, 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0x41, 0xff, 0xe3},
			address:    0x1000,
			wantType:   HookMoveJump,
			wantTarget: 0x12345678abcd,
			wantMatch:  true,
		},
		{
			name:       "an address above 4 GiB",
			code:       []byte{0x48, 0xb8, 0xcd, 0xab, 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0xff, 0xe0},
			address:    0x7ff6a0000000,
			wantType:   HookMoveJump,
			wantTarget: 0x12345678abcd,
			wantMatch:  true,
		},
		{
			name:      "the instructions of a 32-bit hook",
			code:      []byte{0x68, 0x78, 0x56, 0x34, 0x12, 0xc3},
			address:   0x1000,
			wantMatch: false,
		},
		{
			name:      "a single byte",
			code:      []byte{0x90},
			address:   0x1000,
			wantMatch: false,
		},
		{
			name:      "no bytes",
			code:      nil,
			address:   0x1000,
			wantMatch: false,
		},
		{
			name:      "instructions that lead nowhere",
			code:      []byte{0x90, 0x90, 0x90, 0x90, 0x90},
			address:   0x1000,
			wantMatch: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkHook(t, matchHookAMD64, tt.code, tt.address, tt.wantType, tt.wantTarget, tt.wantMatch)
		})
	}
}

func TestMatchHook386(t *testing.T) {
	tests := []struct {
		name       string
		code       []byte
		address    uint64
		wantType   HookType
		wantTarget uint64
		wantMatch  bool
	}{
		{
			name:       "a jump with a positive offset",
			code:       []byte{0xe9, 0x00, 0x01, 0x00, 0x00},
			address:    0x1000,
			wantType:   HookJump,
			wantTarget: 0x1105,
			wantMatch:  true,
		},
		{
			name:       "a call with a negative offset",
			code:       []byte{0xe8, 0xf6, 0xff, 0xff, 0xff},
			address:    0x1000,
			wantType:   HookCall,
			wantTarget: 0x0ffb,
			wantMatch:  true,
		},
		{
			name:       "a return to an address that the entry pushes",
			code:       []byte{0x68, 0x78, 0x56, 0x34, 0x12, 0xc3},
			address:    0x1000,
			wantType:   HookPushReturn,
			wantTarget: 0x12345678,
			wantMatch:  true,
		},
		{
			name:       "a patch in the space for a hot patch",
			code:       []byte{0x8b, 0xff, 0x68, 0x78, 0x56, 0x34, 0x12, 0xc3},
			address:    0x1000,
			wantType:   HookHotPatch,
			wantTarget: 0x12345678,
			wantMatch:  true,
		},
		{
			name:       "a jump to a pointer",
			code:       []byte{0xff, 0x25, 0x78, 0x56, 0x34, 0x12},
			address:    0x1000,
			wantType:   HookJumpIndirect,
			wantTarget: 0x12345678,
			wantMatch:  true,
		},
		{
			name:      "the instructions of a 64-bit hook",
			code:      []byte{0x48, 0xb8, 0xcd, 0xab, 0x78, 0x56, 0x34, 0x12, 0x00, 0x00, 0xff, 0xe0},
			address:   0x1000,
			wantMatch: false,
		},
		{
			name:      "four bytes",
			code:      []byte{0xe9, 0x00, 0x01, 0x00},
			address:   0x1000,
			wantMatch: false,
		},
		{
			name:      "no bytes",
			code:      nil,
			address:   0x1000,
			wantMatch: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			checkHook(t, matchHook386, tt.code, tt.address, tt.wantType, tt.wantTarget, tt.wantMatch)
		})
	}
}

// checkHook compares what match reports for code at address with the want
// values.
func checkHook(t *testing.T, match func([]byte, uint64) (Hook, bool), code []byte, address uint64, wantType HookType, wantTarget uint64, wantMatch bool) {
	t.Helper()
	hook, ok := match(code, address)
	if ok != wantMatch {
		t.Fatalf("match(% x, %#x) matched = %v, want %v", code, address, ok, wantMatch)
	}
	if !ok {
		return
	}
	if hook.Type != wantType {
		t.Errorf("match(% x, %#x) type = %q, want %q", code, address, hook.Type, wantType)
	}
	if hook.Target != wantTarget {
		t.Errorf("match(% x, %#x) target = %#x, want %#x", code, address, hook.Target, wantTarget)
	}
}
