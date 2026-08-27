package packet

import "encoding/binary"

func InternetChecksum(data []byte) uint16 {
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

func ValidIPv4HeaderChecksum(header []byte) bool {
	if len(header) < 20 {
		return false
	}
	headerLength := int(header[0]&0x0f) * 4
	if headerLength < 20 || headerLength > len(header) {
		return false
	}
	return InternetChecksum(header[:headerLength]) == 0
}
