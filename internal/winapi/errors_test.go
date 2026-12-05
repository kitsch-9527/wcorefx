//go:build windows

package winapi

import (
	"errors"
	"fmt"
	"syscall"
	"testing"
)

func TestErrInsufficientBuffer_Error(t *testing.T) {
	tests := []struct {
		name string
		err  *ErrInsufficientBuffer
		want string
	}{
		{"with size and cause", &ErrInsufficientBuffer{Size: 1024, Cause: syscall.Errno(122)}, "The data area passed to a system call is too small."},
		{"with size only", &ErrInsufficientBuffer{Size: 512}, "insufficient buffer: the call needs 512 bytes"},
		{"with cause only", &ErrInsufficientBuffer{Cause: errors.New("buffer too small")}, "buffer too small"},
		{"empty", &ErrInsufficientBuffer{}, "insufficient buffer"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.err.Error(); got != tt.want {
				t.Errorf("Error() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestRequiredSize(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want int
	}{
		{"ErrInsufficientBuffer with size", &ErrInsufficientBuffer{Size: 2048}, 2048},
		{"ErrInsufficientBuffer zero size", &ErrInsufficientBuffer{}, 0},
		{"wrapped error", &ErrInsufficientBuffer{Size: 4096, Cause: syscall.Errno(122)}, 4096},
		{"nil error", nil, 0},
		{"unrelated error", errors.New("other"), 0},
		{"syscall errno", syscall.Errno(122), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := RequiredSize(tt.err); got != tt.want {
				t.Errorf("RequiredSize() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestIsErrInsufficientBuffer(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"ErrInsufficientBuffer", &ErrInsufficientBuffer{}, true},
		{"wrapped ErrInsufficientBuffer", fmt.Errorf("wrapped: %w", &ErrInsufficientBuffer{Size: 100}), true},
		{"ERROR_INSUFFICIENT_BUFFER errno", syscall.Errno(122), true},
		{"nil error", nil, false},
		{"unrelated error", errors.New("other"), false},
		{"different errno", syscall.Errno(5), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsErrInsufficientBuffer(tt.err); got != tt.want {
				t.Errorf("IsErrInsufficientBuffer() = %v, want %v", got, tt.want)
			}
		})
	}
}
