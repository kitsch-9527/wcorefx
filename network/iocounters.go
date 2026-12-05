//go:build windows

package network

import (
	"fmt"
	"net"
	"unsafe"

	"github.com/kitsch-9527/wcorefx/internal/winapi"
)

// NetIOCounters holds network I/O counters for a single interface.
type NetIOCounters struct {
	Name        string
	BytesSent   uint64
	BytesRecv   uint64
	PacketsSent uint64
	PacketsRecv uint64
	ErrorsIn    uint64
	ErrorsOut   uint64
	DropsIn     uint64
	DropsOut    uint64
}

// mibIfRow2 matches the MIB_IF_ROW2 structure from Windows SDK.
type mibIfRow2 struct {
	InterfaceLUID               uint64
	InterfaceIndex              uint32
	InterfaceGuid               [16]byte
	Alias                       [257]uint16
	Description                 [257]uint16
	PhysicalAddressLength       uint32
	PhysicalAddress             [32]byte
	PermanentPhysicalAddress    [32]byte
	Mtu                         uint32
	Type                        uint32
	TunnelType                  uint32
	MediaType                   uint32
	PhysicalMediumType          uint32
	AccessType                  uint32
	DirectionType               uint32
	InterfaceAndOperStatusFlags uint32
	OperStatus                  uint32
	AdminStatus                 uint32
	MediaConnectState           uint32
	NetworkGuid                 [16]byte
	ConnectionType              uint32
	_                           [4]byte
	TransmitLinkSpeed           uint64
	ReceiveLinkSpeed            uint64
	InOctets                    uint64
	InUcastPkts                 uint64
	InNUcastPkts                uint64
	InDiscards                  uint64
	InErrors                    uint64
	InUnknownProtos             uint64
	InUcastOctets               uint64
	InMulticastOctets           uint64
	InBroadcastOctets           uint64
	OutOctets                   uint64
	OutUcastPkts                uint64
	OutNUcastPkts               uint64
	OutDiscards                 uint64
	OutErrors                   uint64
	OutUcastOctets              uint64
	OutMulticastOctets          uint64
	OutBroadcastOctets          uint64
	OutQLen                     uint64
}

// GetNetIOCounters returns network I/O counters for all interfaces.
func GetNetIOCounters() ([]NetIOCounters, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("net.Interfaces failed: %w", err)
	}

	var result []NetIOCounters
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		row, err := getIfEntry2(uint32(iface.Index))
		if err != nil {
			continue
		}

		result = append(result, NetIOCounters{
			Name:        iface.Name,
			BytesSent:   row.OutOctets,
			BytesRecv:   row.InOctets,
			PacketsSent: row.OutUcastPkts + row.OutNUcastPkts,
			PacketsRecv: row.InUcastPkts + row.InNUcastPkts,
			ErrorsIn:    row.InErrors,
			ErrorsOut:   row.OutErrors,
			DropsIn:     row.InDiscards,
			DropsOut:    row.OutDiscards,
		})
	}

	return result, nil
}

func getIfEntry2(ifIndex uint32) (*mibIfRow2, error) {
	// Zero-initialize the structure with the interface index set.
	var row mibIfRow2
	row.InterfaceIndex = ifIndex

	err := winapi.ProcGetIfEntry2.Call(uintptr(unsafe.Pointer(&row)))
	if err != nil {
		return nil, fmt.Errorf("GetIfEntry2(%d) failed: %w", ifIndex, err)
	}
	return &row, nil
}
