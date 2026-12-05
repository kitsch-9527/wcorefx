//go:build windows

package process

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
)

// TestIsConsoleLaunched_Smoke 验证 IsConsoleLaunched 的基本调用行为：
// 返回 (bool, error)，不 panic。
// 在 test runner 通常运行在终端中的前提下，期望返回 true。
func TestIsConsoleLaunched_Smoke(t *testing.T) {
	launched, err := IsConsoleLaunched()
	if err != nil {
		t.Fatalf("IsConsoleLaunched() unexpected error: %v", err)
	}
	// 在 go test 环境中（控制台子系统），期望为 true
	if !launched {
		t.Log("IsConsoleLaunched()=false — 可能运行在无控制台环境或通过 IDE 启动")
	}
}

// childTestEnv 是子进程标志的环境变量名。
const childTestEnv = "GO_TEST_CHILD_CONSOLE"

// TestIsConsoleLaunched_ChildInheritedConsole 在子进程中验证
// IsConsoleLaunched 返回 true（继承自父进程的控制台）。
func TestIsConsoleLaunched_ChildInheritedConsole(t *testing.T) {
	if os.Getenv(childTestEnv) == "1" {
		launched, err := IsConsoleLaunched()
		fmt.Printf("%v,%v", launched, err)
		os.Exit(0)
	}

	out, err := runChild(t, "^TestIsConsoleLaunched_ChildInheritedConsole$")
	if err != nil {
		t.Fatalf("child failed: %v\n%s", err, out)
	}
	launched, errStr := parseChildOutput(out)
	if errStr != "" {
		t.Fatalf("child got error: %s", errStr)
	}
	if !launched {
		t.Fatal("expected IsConsoleLaunched()=true in child (inherited console)")
	}
}

// TestIsConsoleLaunched_ChildFreeConsole 在子进程中先调用 FreeConsole
// 然后验证 IsConsoleLaunched 返回 (false, nil)。
func TestIsConsoleLaunched_ChildFreeConsole(t *testing.T) {
	if os.Getenv(childTestEnv) == "1" {
		// 使用 x/sys/windows 的 FreeConsole 需确保导入路径正确
		// 此处直接调用 syscall 级别的 FreeConsole
		mod := syscall.NewLazyDLL("kernel32.dll")
		freeProc := mod.NewProc("FreeConsole")
		freeProc.Call()

		launched, err := IsConsoleLaunched()
		fmt.Printf("%v,%v", launched, err)
		os.Exit(0)
	}

	out, err := runChild(t, "^TestIsConsoleLaunched_ChildFreeConsole$")
	if err != nil {
		t.Fatalf("child failed: %v\n%s", err, out)
	}
	launched, errStr := parseChildOutput(out)
	if errStr != "" {
		t.Fatalf("child got error: %s", errStr)
	}
	if launched {
		t.Fatal("expected IsConsoleLaunched()=false after FreeConsole")
	}
}

// runChild 启动 test 二进制自身作为子进程，仅运行指定 testRegex 的测试。
func runChild(t *testing.T, testRegex string) ([]byte, error) {
	cmd := exec.Command(os.Args[0], "-test.run="+testRegex)
	cmd.Env = append(os.Environ(), childTestEnv+"=1")
	// 捕获 stdout；stderr 上可能还有其他测试日志
	out, err := cmd.Output()
	return out, err
}

// parseChildOutput 解析子进程输出的 "bool,errString" 格式。
// errString 为空表示无 error。
func parseChildOutput(out []byte) (launched bool, errStr string) {
	s := strings.TrimSpace(string(out))
	parts := strings.SplitN(s, ",", 2)
	if len(parts) != 2 {
		return false, fmt.Sprintf("unexpected output: %q", s)
	}
	launched = parts[0] == "true"
	errStr = parts[1]
	if errStr == "<nil>" {
		errStr = ""
	}
	return
}
