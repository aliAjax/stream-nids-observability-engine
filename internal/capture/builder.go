package capture

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

type TCPFrame struct {
	SourceMAC       [6]byte
	DestinationMAC  [6]byte
	SourceIP        netip.Addr
	DestinationIP   netip.Addr
	SourcePort      uint16
	DestinationPort uint16
	Sequence        uint32
	Acknowledgment  uint32
	Flags           uint8
	Window          uint16
	Payload         []byte
}

type UDPFrame struct {
	SourceMAC       [6]byte
	DestinationMAC  [6]byte
	SourceIP        netip.Addr
	DestinationIP   netip.Addr
	SourcePort      uint16
	DestinationPort uint16
	Payload         []byte
}

func BuildTCP(frame TCPFrame) ([]byte, error) {
	if !frame.SourceIP.IsValid() || !frame.DestinationIP.IsValid() {
		return nil, errors.New("source and destination addresses are required")
	}
	if frame.SourceIP.Is4() != frame.DestinationIP.Is4() {
		return nil, errors.New("source and destination address families differ")
	}
	if frame.SourcePort == 0 || frame.DestinationPort == 0 {
		return nil, errors.New("source and destination ports are required")
	}
	segment := make([]byte, 20+len(frame.Payload))
	binary.BigEndian.PutUint16(segment[0:2], frame.SourcePort)
	binary.BigEndian.PutUint16(segment[2:4], frame.DestinationPort)
	binary.BigEndian.PutUint32(segment[4:8], frame.Sequence)
	binary.BigEndian.PutUint32(segment[8:12], frame.Acknowledgment)
	segment[12] = 5 << 4
	segment[13] = frame.Flags
	window := frame.Window
	if window == 0 {
		window = 65535
	}
	binary.BigEndian.PutUint16(segment[14:16], window)
	copy(segment[20:], frame.Payload)
	if frame.SourceIP.Is4() {
		checksum := transportChecksumIPv4(
			frame.SourceIP,
			frame.DestinationIP,
			6,
			segment,
		)
		binary.BigEndian.PutUint16(segment[16:18], checksum)
		return ethernetIPv4(
			frame.SourceMAC,
			frame.DestinationMAC,
			frame.SourceIP,
			frame.DestinationIP,
			6,
			segment,
		), nil
	}
	checksum := transportChecksumIPv6(
		frame.SourceIP,
		frame.DestinationIP,
		6,
		segment,
	)
	binary.BigEndian.PutUint16(segment[16:18], checksum)
	return ethernetIPv6(
		frame.SourceMAC,
		frame.DestinationMAC,
		frame.SourceIP,
		frame.DestinationIP,
		6,
		segment,
	), nil
}

func BuildUDP(frame UDPFrame) ([]byte, error) {
	if !frame.SourceIP.IsValid() || !frame.DestinationIP.IsValid() {
		return nil, errors.New("source and destination addresses are required")
	}
	if frame.SourceIP.Is4() != frame.DestinationIP.Is4() {
		return nil, errors.New("source and destination address families differ")
	}
	if frame.SourcePort == 0 || frame.DestinationPort == 0 {
		return nil, errors.New("source and destination ports are required")
	}
	segment := make([]byte, 8+len(frame.Payload))
	binary.BigEndian.PutUint16(segment[0:2], frame.SourcePort)
	binary.BigEndian.PutUint16(segment[2:4], frame.DestinationPort)
	binary.BigEndian.PutUint16(segment[4:6], uint16(len(segment)))
	copy(segment[8:], frame.Payload)
	if frame.SourceIP.Is4() {
		checksum := transportChecksumIPv4(
			frame.SourceIP,
			frame.DestinationIP,
			17,
			segment,
		)
		binary.BigEndian.PutUint16(segment[6:8], checksum)
		return ethernetIPv4(
			frame.SourceMAC,
			frame.DestinationMAC,
			frame.SourceIP,
			frame.DestinationIP,
			17,
			segment,
		), nil
	}
	checksum := transportChecksumIPv6(
		frame.SourceIP,
		frame.DestinationIP,
		17,
		segment,
	)
	binary.BigEndian.PutUint16(segment[6:8], checksum)
	return ethernetIPv6(
		frame.SourceMAC,
		frame.DestinationMAC,
		frame.SourceIP,
		frame.DestinationIP,
		17,
		segment,
	), nil
}

func ethernetIPv4(
	sourceMAC [6]byte,
	destinationMAC [6]byte,
	sourceIP netip.Addr,
	destinationIP netip.Addr,
	protocol uint8,
	payload []byte,
) []byte {
	frame := make([]byte, 14+20+len(payload))
	copy(frame[0:6], destinationMAC[:])
	copy(frame[6:12], sourceMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], 0x0800)
	ip := frame[14:34]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(ip[4:6], 1)
	binary.BigEndian.PutUint16(ip[6:8], 0x4000)
	ip[8] = 64
	ip[9] = protocol
	src := sourceIP.As4()
	dst := destinationIP.As4()
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip))
	copy(frame[34:], payload)
	return frame
}

func ethernetIPv6(
	sourceMAC [6]byte,
	destinationMAC [6]byte,
	sourceIP netip.Addr,
	destinationIP netip.Addr,
	protocol uint8,
	payload []byte,
) []byte {
	frame := make([]byte, 14+40+len(payload))
	copy(frame[0:6], destinationMAC[:])
	copy(frame[6:12], sourceMAC[:])
	binary.BigEndian.PutUint16(frame[12:14], 0x86dd)
	ip := frame[14:54]
	ip[0] = 0x60
	binary.BigEndian.PutUint16(ip[4:6], uint16(len(payload)))
	ip[6] = protocol
	ip[7] = 64
	src := sourceIP.As16()
	dst := destinationIP.As16()
	copy(ip[8:24], src[:])
	copy(ip[24:40], dst[:])
	copy(frame[54:], payload)
	return frame
}

func transportChecksumIPv4(
	source netip.Addr,
	destination netip.Addr,
	protocol uint8,
	payload []byte,
) uint16 {
	pseudo := make([]byte, 12+len(payload))
	src := source.As4()
	dst := destination.As4()
	copy(pseudo[0:4], src[:])
	copy(pseudo[4:8], dst[:])
	pseudo[9] = protocol
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(payload)))
	copy(pseudo[12:], payload)
	return checksum(pseudo)
}

func transportChecksumIPv6(
	source netip.Addr,
	destination netip.Addr,
	protocol uint8,
	payload []byte,
) uint16 {
	pseudo := make([]byte, 40+len(payload))
	src := source.As16()
	dst := destination.As16()
	copy(pseudo[0:16], src[:])
	copy(pseudo[16:32], dst[:])
	binary.BigEndian.PutUint32(pseudo[32:36], uint32(len(payload)))
	pseudo[39] = protocol
	copy(pseudo[40:], payload)
	return checksum(pseudo)
}

func checksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data[:2]))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
