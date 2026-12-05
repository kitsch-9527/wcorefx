//go:build windows

package security

import (
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

// RtlAdjustPrivilege 封装 ntdll 的 RtlAdjustPrivilege 原生 API。
func RtlAdjustPrivilege(privilege uint32, enable, current bool, enabled *bool) error {
	return winapi.ProcRtlAdjustPrivilege.Call(
		uintptr(privilege),
		boolToUintptr(enable),
		boolToUintptr(current),
		uintptr(unsafe.Pointer(enabled)),
	)
}

func boolToUintptr(b bool) uintptr {
	if b {
		return 1
	}
	return 0
}
