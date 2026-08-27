package packet

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"time"
)

type LinkType uint16

const (
	EtherTypeIPv4 LinkType = 0x0800
	EtherTypeARP  LinkType = 0x0806
	EtherTypeVLAN LinkType = 0x8100
	EtherTypeQinQ LinkType = 0x88a8
	EtherTypeIPv6 LinkType = 0x86dd
)

type IPProtocol uint8

const (
	ProtocolICMP     IPProtocol = 1
	ProtocolTCP      IPProtocol = 6
	ProtocolUDP      IPProtocol = 17
	ProtocolIPv6ICMP IPProtocol = 58
)

type Ethernet struct {
	Destination [6]byte  `json:"destination"`
	Source      [6]byte  `json:"source"`
	EtherType   LinkType `json:"ether_type"`
	VLANs       []VLAN   `json:"vlans,omitempty"`
}
type VLAN struct {
	Priority     uint8    `json:"priority"`
	DropEligible bool     `json:"drop_eligible"`
	ID           uint16   `json:"id"`
	EtherType    LinkType `json:"ether_type"`
}
type IP struct {
	Version        uint8      `json:"version"`
	Source         netip.Addr `json:"source"`
	Destination    netip.Addr `json:"destination"`
	Protocol       IPProtocol `json:"protocol"`
	TTL            uint8      `json:"ttl"`
	ID             uint32     `json:"id"`
	FragmentOffset uint16     `json:"fragment_offset"`
	MoreFragments  bool       `json:"more_fragments"`
	HeaderLength   uint16     `json:"header_length"`
	PayloadLength  uint32     `json:"payload_length"`
}
type TCP struct {
	SourcePort      uint16      `json:"source_port"`
	DestinationPort uint16      `json:"destination_port"`
	Sequence        uint32      `json:"sequence"`
	Acknowledgment  uint32      `json:"acknowledgment"`
	DataOffset      uint8       `json:"data_offset"`
	Flags           TCPFlags    `json:"flags"`
	Window          uint16      `json:"window"`
	Options         []TCPOption `json:"options,omitempty"`
}
type TCPFlags struct {
	FIN bool `json:"fin"`
	SYN bool `json:"syn"`
	RST bool `json:"rst"`
	PSH bool `json:"psh"`
	ACK bool `json:"ack"`
	URG bool `json:"urg"`
	ECE bool `json:"ece"`
	CWR bool `json:"cwr"`
}
type TCPOption struct {
	Kind uint8  `json:"kind"`
	Data []byte `json:"data,omitempty"`
}
type UDP struct {
	SourcePort      uint16 `json:"source_port"`
	DestinationPort uint16 `json:"destination_port"`
	Length          uint16 `json:"length"`
}
type ICMP struct {
	Type     uint8  `json:"type"`
	Code     uint8  `json:"code"`
	Checksum uint16 `json:"checksum"`
}
type Packet struct {
	Timestamp     time.Time `json:"timestamp"`
	CaptureLength int       `json:"capture_length"`
	WireLength    int       `json:"wire_length"`
	Ethernet      Ethernet  `json:"ethernet"`
	IP            IP        `json:"ip"`
	TCP           *TCP      `json:"tcp,omitempty"`
	UDP           *UDP      `json:"udp,omitempty"`
	ICMP          *ICMP     `json:"icmp,omitempty"`
	Payload       []byte    `json:"payload,omitempty"`
	Truncated     bool      `json:"truncated"`
	Digest        string    `json:"digest"`
}

func MACString(m [6]byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}
func (p Packet) PayloadHex(limit int) string {
	if limit < 0 || limit > len(p.Payload) {
		limit = len(p.Payload)
	}
	return hex.EncodeToString(p.Payload[:limit])
}
func (f TCPFlags) String() string {
	names := make([]string, 0, 8)
	if f.SYN {
		names = append(names, "SYN")
	}
	if f.ACK {
		names = append(names, "ACK")
	}
	if f.FIN {
		names = append(names, "FIN")
	}
	if f.RST {
		names = append(names, "RST")
	}
	if f.PSH {
		names = append(names, "PSH")
	}
	if f.URG {
		names = append(names, "URG")
	}
	if f.ECE {
		names = append(names, "ECE")
	}
	if f.CWR {
		names = append(names, "CWR")
	}
	return fmt.Sprint(names)
}
