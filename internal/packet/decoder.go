package packet

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

var (
	ErrShortFrame  = errors.New("frame is shorter than declared header")
	ErrUnsupported = errors.New("unsupported network protocol")
	ErrMalformed   = errors.New("malformed packet")
)

type Decoder struct {
	MaxFrameBytes int
	MaxVLANs      int
	MaxTCPOptions int
}

func NewDecoder(max int) *Decoder {
	return &Decoder{MaxFrameBytes: max, MaxVLANs: 2, MaxTCPOptions: 40}
}

func (d *Decoder) Decode(raw []byte, at time.Time, wireLength int) (Packet, error) {
	if len(raw) < 14 {
		return Packet{}, ErrShortFrame
	}
	if d.MaxFrameBytes > 0 && len(raw) > d.MaxFrameBytes {
		return Packet{}, fmt.Errorf("frame exceeds %d bytes", d.MaxFrameBytes)
	}
	p := Packet{Timestamp: at.UTC(), CaptureLength: len(raw), WireLength: wireLength}
	if wireLength == 0 {
		p.WireLength = len(raw)
	}
	p.Truncated = p.CaptureLength < p.WireLength
	copy(p.Ethernet.Destination[:], raw[:6])
	copy(p.Ethernet.Source[:], raw[6:12])
	kind := LinkType(binary.BigEndian.Uint16(raw[12:14]))
	offset := 14
	for kind == EtherTypeVLAN || kind == EtherTypeQinQ {
		if len(p.Ethernet.VLANs) >= d.MaxVLANs {
			return Packet{}, fmt.Errorf("too many VLAN tags")
		}
		if len(raw) < offset+4 {
			return Packet{}, ErrShortFrame
		}
		tci := binary.BigEndian.Uint16(raw[offset : offset+2])
		kind = LinkType(binary.BigEndian.Uint16(raw[offset+2 : offset+4]))
		p.Ethernet.VLANs = append(p.Ethernet.VLANs, VLAN{Priority: uint8(tci >> 13), DropEligible: tci&(1<<12) != 0, ID: tci & 0x0fff, EtherType: kind})
		offset += 4
	}
	p.Ethernet.EtherType = kind
	var payload []byte
	var err error
	switch kind {
	case EtherTypeIPv4:
		payload, err = d.decodeIPv4(raw[offset:], &p)
	case EtherTypeIPv6:
		payload, err = d.decodeIPv6(raw[offset:], &p)
	default:
		return Packet{}, fmt.Errorf("%w: ethertype 0x%04x", ErrUnsupported, uint16(kind))
	}
	if err != nil {
		return Packet{}, err
	}
	if p.IP.FragmentOffset > 0 {
		p.Payload = append([]byte(nil), payload...)
		p.Digest = digest(raw)
		return p, nil
	}
	switch p.IP.Protocol {
	case ProtocolTCP:
		p.Payload, err = d.decodeTCP(payload, &p)
	case ProtocolUDP:
		p.Payload, err = d.decodeUDP(payload, &p)
	case ProtocolICMP, ProtocolIPv6ICMP:
		p.Payload, err = d.decodeICMP(payload, &p)
	default:
		p.Payload = append([]byte(nil), payload...)
	}
	p.Digest = digest(raw)
	return p, err
}

func (d *Decoder) decodeIPv4(raw []byte, p *Packet) ([]byte, error) {
	if len(raw) < 20 {
		return nil, ErrShortFrame
	}
	if raw[0]>>4 != 4 {
		return nil, ErrMalformed
	}
	ihl := int(raw[0]&0x0f) * 4
	if ihl < 20 || ihl > 60 || len(raw) < ihl {
		return nil, fmt.Errorf("%w: IPv4 IHL", ErrMalformed)
	}
	if !ValidIPv4HeaderChecksum(raw[:ihl]) {
		return nil, fmt.Errorf("%w: IPv4 header checksum", ErrMalformed)
	}
	total := int(binary.BigEndian.Uint16(raw[2:4]))
	if total < ihl || len(raw) < total {
		return nil, ErrShortFrame
	}
	flagsOffset := binary.BigEndian.Uint16(raw[6:8])
	src := netip.AddrFrom4([4]byte{raw[12], raw[13], raw[14], raw[15]})
	dst := netip.AddrFrom4([4]byte{raw[16], raw[17], raw[18], raw[19]})
	p.IP = IP{Version: 4, Source: src, Destination: dst, Protocol: IPProtocol(raw[9]), TTL: raw[8], ID: uint32(binary.BigEndian.Uint16(raw[4:6])), FragmentOffset: (flagsOffset & 0x1fff) * 8, MoreFragments: flagsOffset&0x2000 != 0, HeaderLength: uint16(ihl), PayloadLength: uint32(total - ihl)}
	return raw[ihl:total], nil
}
func (d *Decoder) decodeIPv6(raw []byte, p *Packet) ([]byte, error) {
	if len(raw) < 40 {
		return nil, ErrShortFrame
	}
	if raw[0]>>4 != 6 {
		return nil, ErrMalformed
	}
	payloadLen := int(binary.BigEndian.Uint16(raw[4:6]))
	total := 40 + payloadLen
	if len(raw) < total {
		return nil, ErrShortFrame
	}
	var s, dst [16]byte
	copy(s[:], raw[8:24])
	copy(dst[:], raw[24:40])
	next := raw[6]
	offset := 40
	for next == 0 || next == 43 || next == 60 {
		if offset+2 > total {
			return nil, ErrShortFrame
		}
		next = raw[offset]
		extLen := (int(raw[offset+1]) + 1) * 8
		if offset+extLen > total {
			return nil, ErrShortFrame
		}
		offset += extLen
	}
	var fragOffset uint16
	var more bool
	var id uint32
	if next == 44 {
		if offset+8 > total {
			return nil, ErrShortFrame
		}
		next = raw[offset]
		frag := binary.BigEndian.Uint16(raw[offset+2 : offset+4])
		fragOffset = (frag >> 3) * 8
		more = frag&1 != 0
		id = binary.BigEndian.Uint32(raw[offset+4 : offset+8])
		offset += 8
	}
	p.IP = IP{Version: 6, Source: netip.AddrFrom16(s), Destination: netip.AddrFrom16(dst), Protocol: IPProtocol(next), TTL: raw[7], ID: id, FragmentOffset: fragOffset, MoreFragments: more, HeaderLength: uint16(offset), PayloadLength: uint32(total - offset)}
	return raw[offset:total], nil
}
func (d *Decoder) decodeTCP(raw []byte, p *Packet) ([]byte, error) {
	if len(raw) < 20 {
		return nil, ErrShortFrame
	}
	hlen := int(raw[12]>>4) * 4
	if hlen < 20 || hlen > 60 || len(raw) < hlen {
		return nil, fmt.Errorf("%w: TCP data offset", ErrMalformed)
	}
	flags := raw[13]
	tcp := &TCP{SourcePort: binary.BigEndian.Uint16(raw[:2]), DestinationPort: binary.BigEndian.Uint16(raw[2:4]), Sequence: binary.BigEndian.Uint32(raw[4:8]), Acknowledgment: binary.BigEndian.Uint32(raw[8:12]), DataOffset: uint8(hlen), Flags: TCPFlags{FIN: flags&1 != 0, SYN: flags&2 != 0, RST: flags&4 != 0, PSH: flags&8 != 0, ACK: flags&16 != 0, URG: flags&32 != 0, ECE: flags&64 != 0, CWR: flags&128 != 0}, Window: binary.BigEndian.Uint16(raw[14:16])}
	opts := raw[20:hlen]
	for len(opts) > 0 && len(tcp.Options) < d.MaxTCPOptions {
		kind := opts[0]
		if kind == 0 {
			tcp.Options = append(tcp.Options, TCPOption{Kind: kind})
			break
		}
		if kind == 1 {
			tcp.Options = append(tcp.Options, TCPOption{Kind: kind})
			opts = opts[1:]
			continue
		}
		if len(opts) < 2 || int(opts[1]) < 2 || int(opts[1]) > len(opts) {
			return nil, fmt.Errorf("%w: TCP option", ErrMalformed)
		}
		n := int(opts[1])
		tcp.Options = append(tcp.Options, TCPOption{Kind: kind, Data: append([]byte(nil), opts[2:n]...)})
		opts = opts[n:]
	}
	p.TCP = tcp
	return append([]byte(nil), raw[hlen:]...), nil
}
func (d *Decoder) decodeUDP(raw []byte, p *Packet) ([]byte, error) {
	if len(raw) < 8 {
		return nil, ErrShortFrame
	}
	length := int(binary.BigEndian.Uint16(raw[4:6]))
	if length < 8 || length > len(raw) {
		return nil, fmt.Errorf("%w: UDP length", ErrMalformed)
	}
	p.UDP = &UDP{SourcePort: binary.BigEndian.Uint16(raw[:2]), DestinationPort: binary.BigEndian.Uint16(raw[2:4]), Length: uint16(length)}
	return append([]byte(nil), raw[8:length]...), nil
}
func (d *Decoder) decodeICMP(raw []byte, p *Packet) ([]byte, error) {
	if len(raw) < 4 {
		return nil, ErrShortFrame
	}
	p.ICMP = &ICMP{Type: raw[0], Code: raw[1], Checksum: binary.BigEndian.Uint16(raw[2:4])}
	return append([]byte(nil), raw[4:]...), nil
}
func digest(raw []byte) string { sum := sha256.Sum256(raw); return fmt.Sprintf("sha256:%x", sum[:]) }
