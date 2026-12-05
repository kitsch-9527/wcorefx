//go:build windows

package process

import (
	"encoding/binary"
	"testing"
	"unsafe"
)

func TestMirrorLayout(t *testing.T) {
	// The offsets and sizes that Windows lays out for the structures of a
	// process of the other width than the calling one, and that the memory
	// of that process holds.
	tests := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"Sizeof(processEnvironmentBlock32)", unsafe.Sizeof(processEnvironmentBlock32{}), 0x14},
		{"Offsetof(processEnvironmentBlock32.BeingDebugged)", unsafe.Offsetof(processEnvironmentBlock32{}.BeingDebugged), 0x02},
		{"Offsetof(processEnvironmentBlock32.Ldr)", unsafe.Offsetof(processEnvironmentBlock32{}.Ldr), 0x0c},
		{"Offsetof(processEnvironmentBlock32.ProcessParameters)", unsafe.Offsetof(processEnvironmentBlock32{}.ProcessParameters), 0x10},

		{"Sizeof(rtlUserProcessParameters32)", unsafe.Sizeof(rtlUserProcessParameters32{}), 0x4c},
		{"Offsetof(rtlUserProcessParameters32.ConsoleHandle)", unsafe.Offsetof(rtlUserProcessParameters32{}.ConsoleHandle), 0x10},
		{"Offsetof(rtlUserProcessParameters32.ConsoleFlags)", unsafe.Offsetof(rtlUserProcessParameters32{}.ConsoleFlags), 0x14},
		{"Offsetof(rtlUserProcessParameters32.StdInputHandle)", unsafe.Offsetof(rtlUserProcessParameters32{}.StdInputHandle), 0x18},
		{"Offsetof(rtlUserProcessParameters32.StdOutputHandle)", unsafe.Offsetof(rtlUserProcessParameters32{}.StdOutputHandle), 0x1c},
		{"Offsetof(rtlUserProcessParameters32.StdErrorHandle)", unsafe.Offsetof(rtlUserProcessParameters32{}.StdErrorHandle), 0x20},
		{"Offsetof(rtlUserProcessParameters32.CurrentDirectoryPathNameLength)", unsafe.Offsetof(rtlUserProcessParameters32{}.CurrentDirectoryPathNameLength), 0x24},
		{"Offsetof(rtlUserProcessParameters32.CurrentDirectoryPathAddress)", unsafe.Offsetof(rtlUserProcessParameters32{}.CurrentDirectoryPathAddress), 0x28},
		{"Offsetof(rtlUserProcessParameters32.CurrentDirectoryHandle)", unsafe.Offsetof(rtlUserProcessParameters32{}.CurrentDirectoryHandle), 0x2c},
		{"Offsetof(rtlUserProcessParameters32.DllPathNameLength)", unsafe.Offsetof(rtlUserProcessParameters32{}.DllPathNameLength), 0x30},
		{"Offsetof(rtlUserProcessParameters32.DllPathAddress)", unsafe.Offsetof(rtlUserProcessParameters32{}.DllPathAddress), 0x34},
		{"Offsetof(rtlUserProcessParameters32.ImagePathNameLength)", unsafe.Offsetof(rtlUserProcessParameters32{}.ImagePathNameLength), 0x38},
		{"Offsetof(rtlUserProcessParameters32.ImagePathAddress)", unsafe.Offsetof(rtlUserProcessParameters32{}.ImagePathAddress), 0x3c},
		{"Offsetof(rtlUserProcessParameters32.CommandLineLength)", unsafe.Offsetof(rtlUserProcessParameters32{}.CommandLineLength), 0x40},
		{"Offsetof(rtlUserProcessParameters32.CommandLineAddress)", unsafe.Offsetof(rtlUserProcessParameters32{}.CommandLineAddress), 0x44},
		{"Offsetof(rtlUserProcessParameters32.EnvironmentAddress)", unsafe.Offsetof(rtlUserProcessParameters32{}.EnvironmentAddress), 0x48},

		{"Sizeof(processBasicInformation64)", unsafe.Sizeof(processBasicInformation64{}), 48},
		{"Offsetof(processBasicInformation64.PebBaseAddress)", unsafe.Offsetof(processBasicInformation64{}.PebBaseAddress), 0x08},
		{"Offsetof(processBasicInformation64.UniqueProcessID)", unsafe.Offsetof(processBasicInformation64{}.UniqueProcessID), 0x20},

		{"Sizeof(processEnvironmentBlock64)", unsafe.Sizeof(processEnvironmentBlock64{}), 0x28},
		{"Offsetof(processEnvironmentBlock64.BeingDebugged)", unsafe.Offsetof(processEnvironmentBlock64{}.BeingDebugged), 0x02},
		{"Offsetof(processEnvironmentBlock64.Ldr)", unsafe.Offsetof(processEnvironmentBlock64{}.Ldr), 0x18},
		{"Offsetof(processEnvironmentBlock64.ProcessParameters)", unsafe.Offsetof(processEnvironmentBlock64{}.ProcessParameters), 0x20},

		{"Sizeof(rtlUserProcessParameters64)", unsafe.Sizeof(rtlUserProcessParameters64{}), 0x88},
		{"Offsetof(rtlUserProcessParameters64.ConsoleHandle)", unsafe.Offsetof(rtlUserProcessParameters64{}.ConsoleHandle), 0x10},
		{"Offsetof(rtlUserProcessParameters64.ConsoleFlags)", unsafe.Offsetof(rtlUserProcessParameters64{}.ConsoleFlags), 0x18},
		{"Offsetof(rtlUserProcessParameters64.StdInputHandle)", unsafe.Offsetof(rtlUserProcessParameters64{}.StdInputHandle), 0x20},
		{"Offsetof(rtlUserProcessParameters64.StdOutputHandle)", unsafe.Offsetof(rtlUserProcessParameters64{}.StdOutputHandle), 0x28},
		{"Offsetof(rtlUserProcessParameters64.StdErrorHandle)", unsafe.Offsetof(rtlUserProcessParameters64{}.StdErrorHandle), 0x30},
		{"Offsetof(rtlUserProcessParameters64.CurrentDirectoryPathNameLength)", unsafe.Offsetof(rtlUserProcessParameters64{}.CurrentDirectoryPathNameLength), 0x38},
		{"Offsetof(rtlUserProcessParameters64.CurrentDirectoryPathAddress)", unsafe.Offsetof(rtlUserProcessParameters64{}.CurrentDirectoryPathAddress), 0x40},
		{"Offsetof(rtlUserProcessParameters64.CurrentDirectoryHandle)", unsafe.Offsetof(rtlUserProcessParameters64{}.CurrentDirectoryHandle), 0x48},
		{"Offsetof(rtlUserProcessParameters64.DllPathNameLength)", unsafe.Offsetof(rtlUserProcessParameters64{}.DllPathNameLength), 0x50},
		{"Offsetof(rtlUserProcessParameters64.DllPathAddress)", unsafe.Offsetof(rtlUserProcessParameters64{}.DllPathAddress), 0x58},
		{"Offsetof(rtlUserProcessParameters64.ImagePathNameLength)", unsafe.Offsetof(rtlUserProcessParameters64{}.ImagePathNameLength), 0x60},
		{"Offsetof(rtlUserProcessParameters64.ImagePathAddress)", unsafe.Offsetof(rtlUserProcessParameters64{}.ImagePathAddress), 0x68},
		{"Offsetof(rtlUserProcessParameters64.CommandLineLength)", unsafe.Offsetof(rtlUserProcessParameters64{}.CommandLineLength), 0x70},
		{"Offsetof(rtlUserProcessParameters64.CommandLineAddress)", unsafe.Offsetof(rtlUserProcessParameters64{}.CommandLineAddress), 0x78},
		{"Offsetof(rtlUserProcessParameters64.EnvironmentAddress)", unsafe.Offsetof(rtlUserProcessParameters64{}.EnvironmentAddress), 0x80},

		{"Sizeof(ioCounters)", unsafe.Sizeof(ioCounters{}), 48},
	}
	for _, tt := range tests {
		if tt.got != tt.want {
			t.Errorf("%s = %#x, want %#x", tt.name, tt.got, tt.want)
		}
	}
}

func TestUnicodeStringIn(t *testing.T) {
	// The string lies at 16 in the buffer.
	buffer := make([]byte, 32)
	units := []uint16{'h', 'i', 0}
	for i, unit := range units {
		binary.LittleEndian.PutUint16(buffer[16+2*i:], unit)
	}
	pointer := (*uint16)(unsafe.Pointer(&buffer[16]))

	tests := []struct {
		name   string
		string unicodeString
		want   string
	}{
		{"no buffer", unicodeString{Length: 4}, ""},
		{"no length", unicodeString{Buffer: pointer}, ""},
		{"the string", unicodeString{Length: 4, MaximumLength: 6, Buffer: pointer}, "hi"},
		{"a length beyond the buffer", unicodeString{Length: 200, Buffer: pointer}, ""},
		{"an odd length", unicodeString{Length: 3, Buffer: pointer}, "h"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.string.stringIn(buffer); got != tt.want {
				t.Errorf("stringIn() = %q, want %q", got, tt.want)
			}
		})
	}
}
