//go:build windows

package process

import (
	"os"
	"testing"
)

func TestCPUTimes(t *testing.T) {
	ct, err := CPUTimes(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("CPUTimes() failed: %v", err)
	}
	if ct == nil {
		t.Fatal("CPUTimes() returned nil")
	}
	if ct.CreateTime.Nanoseconds() == 0 {
		t.Error("CPUTimes: CreateTime is zero")
	}
	if ct.KernelTime.Nanoseconds() < 0 {
		t.Error("CPUTimes: KernelTime is negative")
	}
	if ct.UserTime.Nanoseconds() < 0 {
		t.Error("CPUTimes: UserTime is negative")
	}
}
