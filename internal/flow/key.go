package flow

import (
	"fmt"
	"net/netip"

	"github.com/enterprise-labs/stream-nids-engine/internal/packet"
)

type Endpoint struct {
	Address netip.Addr `json:"address"`
	Port    uint16     `json:"port"`
}
type Key struct {
	Protocol packet.IPProtocol `json:"protocol"`
	A        Endpoint          `json:"a"`
	B        Endpoint          `json:"b"`
}
type Direction uint8

const (
	AToB Direction = iota + 1
	BToA
)

func FromPacket(p packet.Packet) (Key, Direction, error) {
	var sp, dp uint16
	if p.TCP != nil {
		sp = p.TCP.SourcePort
		dp = p.TCP.DestinationPort
	} else if p.UDP != nil {
		sp = p.UDP.SourcePort
		dp = p.UDP.DestinationPort
	} else {
		return Key{}, 0, fmt.Errorf("packet protocol %d has no port flow", p.IP.Protocol)
	}
	src := Endpoint{p.IP.Source, sp}
	dst := Endpoint{p.IP.Destination, dp}
	if less(src, dst) {
		return Key{Protocol: p.IP.Protocol, A: src, B: dst}, AToB, nil
	}
	return Key{Protocol: p.IP.Protocol, A: dst, B: src}, BToA, nil
}
func less(a, b Endpoint) bool {
	if c := a.Address.Compare(b.Address); c != 0 {
		return c < 0
	}
	return a.Port < b.Port
}
func (k Key) String() string {
	return fmt.Sprintf("%s:%d-%s:%d/%d", k.A.Address, k.A.Port, k.B.Address, k.B.Port, k.Protocol)
}
func (d Direction) Reverse() Direction {
	if d == AToB {
		return BToA
	}
	return AToB
}
