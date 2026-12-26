package packet

import (
	"encoding/binary"
	"errors"
	"testing"
)

func TestDecodeTCPEvent(t *testing.T) {
	raw := make([]byte, EventSize)
	binary.BigEndian.PutUint64(raw[0:8], 1234)
	binary.BigEndian.PutUint32(raw[8:12], 7)
	binary.BigEndian.PutUint32(raw[12:16], 60)
	copy(raw[16:20], []byte{10, 0, 1, 2})
	copy(raw[20:24], []byte{10, 0, 1, 3})
	binary.BigEndian.PutUint16(raw[24:26], 40)
	binary.BigEndian.PutUint16(raw[30:32], 49152)
	binary.BigEndian.PutUint16(raw[32:34], 8080)
	binary.BigEndian.PutUint16(raw[34:36], 0x12) // SYN | ACK
	raw[36] = EventVersion
	raw[37] = 4
	raw[38] = ProtocolTCP
	raw[39] = DirectionIngress
	raw[40] = FlagPortsValid | FlagTCPFlagsValid

	event, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := event.Source.String(), "10.0.1.2"; got != want {
		t.Fatalf("source = %s, want %s", got, want)
	}
	if event.SourcePort != 49152 || event.DestinationPort != 8080 {
		t.Fatalf("unexpected tuple ports: %d -> %d", event.SourcePort, event.DestinationPort)
	}
	if got, want := event.TCPFlagsString(), "[SYN ACK]"; got != want {
		t.Fatalf("TCP flags = %s, want %s", got, want)
	}
}

func TestDecodeFragmentWithoutPorts(t *testing.T) {
	raw := make([]byte, EventSize)
	copy(raw[16:20], []byte{10, 0, 1, 2})
	copy(raw[20:24], []byte{10, 0, 1, 3})
	binary.BigEndian.PutUint16(raw[26:28], 0x1234)
	binary.BigEndian.PutUint16(raw[28:30], 16)
	raw[36] = EventVersion
	raw[37] = 4
	raw[38] = ProtocolTCP
	raw[39] = DirectionEgress
	raw[40] = FlagFragmented

	event, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	if event.HasPorts() || event.HasTCPFlags() {
		t.Fatal("non-initial fragment unexpectedly has TCP fields")
	}
	if !event.IsFragmented() || event.FragmentOffset != 16 {
		t.Fatalf("fragment metadata was not decoded: %+v", event)
	}
}

func TestDecodeRejectsInvalidEvent(t *testing.T) {
	if _, err := Decode(make([]byte, EventSize-1)); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("Decode error = %v, want ErrInvalidEvent", err)
	}
	raw := make([]byte, EventSize)
	raw[36], raw[37], raw[38], raw[39] = EventVersion, 4, ProtocolTCP, DirectionIngress
	raw[36] = EventVersion + 1
	if _, err := Decode(raw); !errors.Is(err, ErrInvalidEvent) {
		t.Fatalf("Decode version error = %v, want ErrInvalidEvent", err)
	}
}
