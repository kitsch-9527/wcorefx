//go:build windows && 386

package process

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"
	"unicode/utf16"
)

// The test reads no 64-bit process: one runs under WoW64 alone, and not on
// every machine. It lays the memory of one out in the same way and reads
// that.

// fakeMemory stands in for the memory of a 64-bit process. It holds blocks
// of bytes at addresses, and it answers a read that lies in one block.
type fakeMemory map[uint64][]byte

func (m fakeMemory) read(address uint64, size uint) ([]byte, error) {
	for start, block := range m {
		if address >= start && address+uint64(size) <= start+uint64(len(block)) {
			return block[address-start : address-start+uint64(size)], nil
		}
	}
	return nil, errors.New("no memory at this address")
}

// Addresses at which the test lays out a 64-bit process.
const (
	fakePEB     = 0x000000007ffdf000
	fakeLoader  = 0x0000000077120000
	fakeStrings = 0x0000000010000000
	fakeHead    = 0x0000000077121000
	fakeSize    = 0x100
)

// fakeEntry is a loader entry of the test.
type fakeEntry struct {
	address uint64
	next    uint64
	base    uint64
	size    uint32
	path    string
	name    string
}

// fakeSpace is the memory of a 64-bit process as the test lays it out.
type fakeSpace struct {
	memory fakeMemory
	// strings holds the text of every string, behind each other.
	strings []byte
	used    int
}

func newFakeSpace() *fakeSpace {
	s := &fakeSpace{memory: make(fakeMemory)}
	s.strings = make([]byte, 65536)
	s.memory[fakeStrings] = s.strings
	return s
}

// text writes text behind the strings of the space and lays out the
// UNICODE_STRING that names it at the offset of block.
func (s *fakeSpace) text(block []byte, offset int, text string) {
	units := utf16.Encode([]rune(text))
	start := s.used
	for _, unit := range units {
		binary.LittleEndian.PutUint16(s.strings[s.used:], unit)
		s.used += 2
	}
	binary.LittleEndian.PutUint16(block[offset:], uint16(2*len(units)))
	binary.LittleEndian.PutUint16(block[offset+2:], uint16(2*len(units)+2))
	binary.LittleEndian.PutUint64(block[offset+8:], fakeStrings+uint64(start))
}

// addEntry lays out the loader entry e.
func (s *fakeSpace) addEntry(e fakeEntry) {
	block := make([]byte, fakeSize)
	s.memory[e.address] = block
	binary.LittleEndian.PutUint64(block[loaderLinksOffset:], e.next)
	binary.LittleEndian.PutUint64(block[loaderBaseOffset:], e.base)
	binary.LittleEndian.PutUint32(block[loaderSizeOffset:], e.size)
	s.text(block, loaderPathOffset, e.path)
	s.text(block, loaderNameOffset, e.name)
}

// list makes the loader list that starts with the first of the entries,
// and returns its modules. The list has a head of its own, as the one in a
// process has, and every entry says which one comes after it.
func (s *fakeSpace) list(entries ...fakeEntry) ([]Module, error) {
	peb := make([]byte, fakeSize)
	loader := make([]byte, fakeSize)
	head := make([]byte, 16)
	s.memory[fakePEB] = peb
	s.memory[fakeLoader] = loader
	s.memory[fakeHead] = head
	for _, entry := range entries {
		s.addEntry(entry)
	}
	// The process environment block records the loader data, which records
	// the list of modules in load order.
	binary.LittleEndian.PutUint64(peb[0x18:], fakeLoader)
	binary.LittleEndian.PutUint64(loader[0x10:], fakeHead)
	binary.LittleEndian.PutUint64(head[0:], entries[0].address)
	return loaderList(s.memory.read, fakePEB)
}

func TestLoaderList(t *testing.T) {
	// Two entries that form a circle, as a loader list ends.
	first := fakeEntry{address: 0x77121100, next: 0x77122200, base: 0x140000000, size: 0x1000, path: `C:\Windows\notepad.exe`, name: "notepad.exe"}
	second := fakeEntry{address: 0x77122200, next: 0x0000000077121000, base: 0x7ffa0000, size: 0x1a0000, path: `C:\Windows\SYSTEM32\ntdll.dll`, name: "ntdll.dll"}

	t.Run("two modules in the order of their entries", func(t *testing.T) {
		got, err := newFakeSpace().list(first, second)
		if err != nil {
			t.Fatalf("loaderList() failed: %v", err)
		}
		want := []Module{
			{Base: 0x140000000, Size: 0x1000, Path: `C:\Windows\notepad.exe`, Name: "notepad.exe"},
			{Base: 0x7ffa0000, Size: 0x1a0000, Path: `C:\Windows\SYSTEM32\ntdll.dll`, Name: "ntdll.dll"},
		}
		if len(got) != len(want) {
			t.Fatalf("loaderList() returned %d modules, want %d", len(got), len(want))
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("loaderList() gave %+v for the module %d, want %+v", got[i], i, want[i])
			}
		}
	})

	t.Run("a module whose name the entry does not record", func(t *testing.T) {
		unnamed := first
		unnamed.name = ""
		got, err := newFakeSpace().list(unnamed, second)
		if err != nil {
			t.Fatalf("loaderList() failed: %v", err)
		}
		if got[0].Name != "notepad.exe" {
			t.Errorf("the module has the name %q, want the name of its file", got[0].Name)
		}
	})

	t.Run("a module without a path and a name", func(t *testing.T) {
		anonymous := second
		anonymous.path, anonymous.name = "", ""
		got, err := newFakeSpace().list(first, anonymous)
		if err != nil {
			t.Fatalf("loaderList() failed: %v", err)
		}
		if got[1].Name != "module_7FFA0000" {
			t.Errorf("the module has the name %q, want its base address in it", got[1].Name)
		}
	})

	t.Run("a module with a name and without a path", func(t *testing.T) {
		named := second
		named.path = ""
		got, err := newFakeSpace().list(first, named)
		if err != nil {
			t.Fatalf("loaderList() failed: %v", err)
		}
		if got[1].Name != "ntdll.dll" || got[1].Path != "" {
			t.Errorf("the module is %q, %q; want %q and no path", got[1].Name, got[1].Path, "ntdll.dll")
		}
	})

	t.Run("a process without loader data", func(t *testing.T) {
		space := newFakeSpace()
		space.memory[fakePEB] = make([]byte, fakeSize)
		_, err := loaderList(space.memory.read, fakePEB)
		if err == nil || !strings.Contains(err.Error(), "no loader data") {
			t.Errorf("loaderList() failed with %v, want an error that reports the missing loader data", err)
		}
	})

	corrupt := []struct {
		name string
		next uint64
		want string
	}{
		{"an entry that comes back to itself", first.address, "corrupt"},
		{"an entry without a successor", 0, "corrupt"},
		{"an entry that names memory that the process does not have", 0xdead0000, "no memory"},
	}
	for _, tt := range corrupt {
		t.Run(tt.name, func(t *testing.T) {
			broken := first
			broken.next = tt.next
			_, err := newFakeSpace().list(broken, second)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("loaderList() failed with %v, want an error that reports the list %q", err, tt.want)
			}
		})
	}

	t.Run("a list that does not end", func(t *testing.T) {
		space := newFakeSpace()
		entries := make([]fakeEntry, maxLoaderEntries)
		for i := range entries {
			// Every entry leads to the next, and the last one back to the
			// first, so that the list has no end.
			next := 0x20000000 + uint64(i+1)*fakeSize
			if i == len(entries)-1 {
				next = 0x20000000
			}
			entries[i] = fakeEntry{address: 0x20000000 + uint64(i)*fakeSize, next: next, name: "m.dll"}
		}
		_, err := space.list(entries...)
		if err == nil || !strings.Contains(err.Error(), "more than") {
			t.Errorf("loaderList() failed with %v, want an error that reports the length of the list", err)
		}
	})
}
