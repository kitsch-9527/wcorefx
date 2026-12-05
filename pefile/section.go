package pefile

import "fmt"

// Section provides a higher-level view of a PE section with a string name.
type Section struct {
	ImageSectionHeader
}

// NameString returns the section name as a Go string, trimming null bytes.
func (s *Section) NameString() string {
	var name []byte
	for _, b := range s.Name {
		if b == 0 {
			break
		}
		name = append(name, b)
	}
	return string(name)
}

func (s *Section) String() string {
	return fmt.Sprintf("%s VA=0x%X VSize=%d RSize=%d ROffset=0x%X",
		s.NameString(), s.VirtualAddress, s.VirtualSize,
		s.SizeOfRawData, s.PointerToRawData)
}
