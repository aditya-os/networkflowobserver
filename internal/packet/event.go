package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

const (
	EventSize    = 48
	EventVersion = 1

	ProtocolTCP = 6

	DirectionIngress = 0
	DirectionEgress  = 1

	FlagFragmented    = 1 << 0
	FlagMoreFragments = 1 << 1
	FlagPortsValid    = 1 << 2
	FlagTCPFlagsValid = 1 << 3
)

var ErrInvalidEvent = errors.New("invalid packet event")

// Event mirrors struct packet_event in src/flow_tuple.bpf.c. Multi-byte
// integers are encoded big-endian; IPv4 addresses use their packet bytes.
type Event struct {
	TimestampNS     uint64
	IfIndex         uint32
	FrameLength     uint32
	Source          netip.Addr
	Destination     netip.Addr
	IPLength        uint16
	FragmentID      uint16
	FragmentOffset  uint16 // bytes, not eight-byte units
	SourcePort      uint16
	DestinationPort uint16
	TCPFlags        uint16
	Version         uint8
	IPVersion       uint8
	IPProtocol      uint8
	Direction       uint8
	EventFlags      uint8
}

func Decode(raw []byte) (Event, error) {
	if len(raw) != EventSize {
		return Event{}, fmt.Errorf("%w: got %d bytes, want %d", ErrInvalidEvent, len(raw), EventSize)
	}
	if raw[36] != EventVersion {
		return Event{}, fmt.Errorf("%w: unsupported version %d", ErrInvalidEvent, raw[36])
	}
	if raw[37] != 4 || raw[38] != ProtocolTCP {
		return Event{}, fmt.Errorf("%w: unsupported IP version/protocol %d/%d", ErrInvalidEvent, raw[37], raw[38])
	}
	if raw[39] != DirectionIngress && raw[39] != DirectionEgress {
		return Event{}, fmt.Errorf("%w: unknown direction %d", ErrInvalidEvent, raw[39])
	}

	return Event{
		TimestampNS:     binary.BigEndian.Uint64(raw[0:8]),
		IfIndex:         binary.BigEndian.Uint32(raw[8:12]),
		FrameLength:     binary.BigEndian.Uint32(raw[12:16]),
		Source:          netip.AddrFrom4([4]byte{raw[16], raw[17], raw[18], raw[19]}),
		Destination:     netip.AddrFrom4([4]byte{raw[20], raw[21], raw[22], raw[23]}),
		IPLength:        binary.BigEndian.Uint16(raw[24:26]),
		FragmentID:      binary.BigEndian.Uint16(raw[26:28]),
		FragmentOffset:  binary.BigEndian.Uint16(raw[28:30]),
		SourcePort:      binary.BigEndian.Uint16(raw[30:32]),
		DestinationPort: binary.BigEndian.Uint16(raw[32:34]),
		TCPFlags:        binary.BigEndian.Uint16(raw[34:36]),
		Version:         raw[36],
		IPVersion:       raw[37],
		IPProtocol:      raw[38],
		Direction:       raw[39],
		EventFlags:      raw[40],
	}, nil
}

func (e Event) IsFragmented() bool { return e.EventFlags&FlagFragmented != 0 }

func (e Event) MoreFragments() bool { return e.EventFlags&FlagMoreFragments != 0 }

func (e Event) HasPorts() bool { return e.EventFlags&FlagPortsValid != 0 }

func (e Event) HasTCPFlags() bool { return e.EventFlags&FlagTCPFlagsValid != 0 }

func (e Event) DirectionName() string {
	if e.Direction == DirectionIngress {
		return "ingress"
	}
	return "egress"
}

func (e Event) TCPFlagsString() string {
	if !e.HasTCPFlags() {
		return "unavailable"
	}

	flags := []struct {
		mask uint16
		name string
	}{
		{0x001, "FIN"}, {0x002, "SYN"}, {0x004, "RST"},
		{0x008, "PSH"}, {0x010, "ACK"}, {0x020, "URG"},
		{0x040, "ECE"}, {0x080, "CWR"}, {0x100, "NS"},
	}

	var names []string
	for _, flag := range flags {
		if e.TCPFlags&flag.mask != 0 {
			names = append(names, flag.name)
		}
	}
	if len(names) == 0 {
		return "none"
	}
	return fmt.Sprint(names)
}

func (e Event) String() string {
	source := e.Source.String()
	destination := e.Destination.String()
	if e.HasPorts() {
		source = netip.AddrPortFrom(e.Source, e.SourcePort).String()
		destination = netip.AddrPortFrom(e.Destination, e.DestinationPort).String()
	} else {
		source += ":?"
		destination += ":?"
	}

	line := fmt.Sprintf(
		"time_ns=%d dir=%s ifindex=%d proto=TCP src=%s dst=%s ip_len=%d frame_len=%d tcp_flags=%s",
		e.TimestampNS, e.DirectionName(), e.IfIndex, source, destination,
		e.IPLength, e.FrameLength, e.TCPFlagsString(),
	)
	if e.IsFragmented() {
		line += fmt.Sprintf(" fragment_id=0x%04x fragment_offset=%d more_fragments=%t",
			e.FragmentID, e.FragmentOffset, e.MoreFragments())
	}
	return line
}
