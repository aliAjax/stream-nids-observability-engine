package packet_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/enterprise-labs/stream-nids-engine/internal/capture"
	"github.com/enterprise-labs/stream-nids-engine/internal/packet"
)

func TestDecoderIPv4TCP(t *testing.T) {
	frame, err := capture.BuildTCP(capture.TCPFrame{
		SourceIP:        netip.MustParseAddr("192.0.2.1"),
		DestinationIP:   netip.MustParseAddr("198.51.100.1"),
		SourcePort:      12345,
		DestinationPort: 80,
		Sequence:        99,
		Flags:           0x18,
		Payload:         []byte("GET / HTTP/1.1\r\n\r\n"),
	})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := packet.NewDecoder(65535).Decode(frame, time.Unix(1, 0), len(frame))
	if err != nil {
		t.Fatal(err)
	}
	if decoded.IP.Version != 4 || decoded.TCP == nil {
		t.Fatalf("unexpected packet: %#v", decoded)
	}
	if decoded.TCP.SourcePort != 12345 || decoded.TCP.DestinationPort != 80 {
		t.Fatalf("unexpected ports: %#v", decoded.TCP)
	}
	if string(decoded.Payload) != "GET / HTTP/1.1\r\n\r\n" {
		t.Fatalf("unexpected payload %q", decoded.Payload)
	}
}

func TestDecoderRejectsCorruptIPv4Checksum(t *testing.T) {
	frame, err := capture.BuildUDP(capture.UDPFrame{
		SourceIP:        netip.MustParseAddr("192.0.2.2"),
		DestinationIP:   netip.MustParseAddr("198.51.100.2"),
		SourcePort:      53000,
		DestinationPort: 53,
		Payload:         []byte{0, 1, 2, 3},
	})
	if err != nil {
		t.Fatal(err)
	}
	frame[22] ^= 0xff
	if _, err := packet.NewDecoder(65535).Decode(frame, time.Now(), len(frame)); err == nil {
		t.Fatal("expected checksum validation error")
	}
}
