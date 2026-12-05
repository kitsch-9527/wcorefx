//go:build windows

package winapi

//go:generate env GOOS= GOARCH= go run golang.org/x/sys/windows/mkwinsyscall -output zsyscall_windows.go syscall_windows.go
