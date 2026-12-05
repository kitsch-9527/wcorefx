//go:build windows

package process

import (
	"errors"
	"syscall"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

// IsConsoleLaunched 检测当前进程是否在终端（控制台）中启动。
//
// 实现原理：调用 GetConsoleProcessList 检查当前控制台的进程共享数。
//   - 返回值 > 1   → 控制台被多个进程共享（如从 cmd.exe 启动）→ true
//   - 返回值 == 1  → 只有本进程拥有该控制台（如双击启动）     → false
//   - 返回值 == 0  → 进程没有控制台（GUI 子系统程序）        → false
//
// XP 兼容性：GetConsoleProcessList 自 Windows XP 起可用。
func IsConsoleLaunched() (bool, error) {
	var list [2]uint32
	ret, err := winapi.ProcGetConsoleProcessList.CallRet(
		uintptr(unsafe.Pointer(&list[0])),
		uintptr(len(list)),
	)
	// 无控制台时 GetConsoleProcessList 返回 0：
	//   - e1==0  → ConvWin32 映射为 EINVAL
	//   - e1≠0   → 通常为 ERROR_INVALID_HANDLE(6)（FreeConsole 后）
	// 两种情况都意味着进程没有关联的控制台，应返回 (false, nil)。
	const errInvalidHandle = syscall.Errno(6)

	if err != nil {
		if errors.Is(err, syscall.EINVAL) ||
			errors.Is(err, errInvalidHandle) {
			return false, nil
		}
		return false, err
	}
	return ret > 1, nil
}
