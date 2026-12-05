//go:build windows

package process

import (
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	user32          = windows.NewLazySystemDLL("user32.dll")
	registerClass   = user32.NewProc("RegisterClassExW")
	unregisterClass = user32.NewProc("UnregisterClassW")
	createWindowEx  = user32.NewProc("CreateWindowExW")
	destroyWindow   = user32.NewProc("DestroyWindow")
	defWindowProc   = user32.NewProc("DefWindowProcW")
)

// wndClassEx mirrors the Win32 WNDCLASSEX structure.
type wndClassEx struct {
	Size        uint32
	Style       uint32
	WindowProc  uintptr
	ClassExtra  int32
	WindowExtra int32
	Instance    windows.Handle
	Icon        windows.Handle
	Cursor      windows.Handle
	Background  windows.Handle
	MenuName    *uint16
	ClassName   *uint16
	SmallIcon   windows.Handle
}

// The class and the title of the window that the test makes.
const (
	testWindowClass = "wcorefx-process-test-window"
	testWindowTitle = "wcorefx test"
)

// makeWindow makes a top-level window of the test, which stays hidden. The
// test destroys the window when it ends.
func makeWindow(t *testing.T) windows.HWND {
	t.Helper()
	// A window belongs to the thread that made it, and only that thread
	// destroys it.
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)

	className, err := windows.UTF16PtrFromString(testWindowClass)
	if err != nil {
		t.Fatal(err)
	}
	title, err := windows.UTF16PtrFromString(testWindowTitle)
	if err != nil {
		t.Fatal(err)
	}
	var instance windows.Handle
	if err := windows.GetModuleHandleEx(0, nil, &instance); err != nil {
		t.Fatal(err)
	}

	class := wndClassEx{
		Size:       uint32(unsafe.Sizeof(wndClassEx{})),
		WindowProc: windows.NewCallback(windowProc),
		Instance:   instance,
		ClassName:  className,
	}
	if atom, _, err := registerClass.Call(uintptr(unsafe.Pointer(&class))); atom == 0 {
		t.Fatalf("register the class of the window: %v", err)
	}
	t.Cleanup(func() {
		unregisterClass.Call(uintptr(unsafe.Pointer(className)), uintptr(instance))
	})

	// A window without WS_VISIBLE stays hidden.
	const hidden = 0
	window, _, err := createWindowEx.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(title)),
		hidden,
		0, 0, 0, 0,
		0, 0,
		uintptr(instance),
		0,
	)
	if window == 0 {
		t.Fatalf("make the window: %v", err)
	}
	t.Cleanup(func() { destroyWindow.Call(window) })
	return windows.HWND(window)
}

// windowProc is the window procedure of the window of the test. It leaves
// every message to Windows.
func windowProc(window uintptr, message uint32, wParam, lParam uintptr) uintptr {
	result, _, _ := defWindowProc.Call(window, uintptr(message), wParam, lParam)
	return result
}

func TestWindows(t *testing.T) {
	window := makeWindow(t)

	listed, err := Windows()
	if err != nil {
		t.Fatalf("Windows() failed: %v", err)
	}
	for _, w := range listed {
		if w.Handle != window {
			continue
		}
		if w.Title != testWindowTitle {
			t.Errorf("the window of the test has the title %q, want %q", w.Title, testWindowTitle)
		}
		if w.ClassName != testWindowClass {
			t.Errorf("the window of the test has the class name %q, want %q", w.ClassName, testWindowClass)
		}
		if w.Visible {
			t.Error("the window of the test is visible, want a hidden one")
		}
		return
	}
	t.Errorf("Windows() does not list the window %#x of the test among %d windows", window, len(listed))
}
