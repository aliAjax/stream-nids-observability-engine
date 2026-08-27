package capture

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"
)

var (
	ErrPCAPMagic    = errors.New("unsupported pcap magic")
	ErrPCAPLinkType = errors.New("unsupported pcap link type")
)

type CapturedFrame struct {
	Timestamp  time.Time
	Captured   uint32
	WireLength uint32
	Data       []byte
}

type PCAPReader struct {
	reader    *bufio.Reader
	order     binary.ByteOrder
	nanos     bool
	snapLen   uint32
	linkType  uint32
	maxPacket uint32
}

func NewPCAPReader(reader io.Reader, maxPacket uint32) (*PCAPReader, error) {
	buffered := bufio.NewReaderSize(reader, 64*1024)
	header := make([]byte, 24)
	if _, err := io.ReadFull(buffered, header); err != nil {
		return nil, fmt.Errorf("read pcap global header: %w", err)
	}
	var order binary.ByteOrder
	nanos := false
	switch binary.LittleEndian.Uint32(header[:4]) {
	case 0xa1b2c3d4:
		order = binary.LittleEndian
	case 0xa1b23c4d:
		order = binary.LittleEndian
		nanos = true
	default:
		switch binary.BigEndian.Uint32(header[:4]) {
		case 0xa1b2c3d4:
			order = binary.BigEndian
		case 0xa1b23c4d:
			order = binary.BigEndian
			nanos = true
		default:
			return nil, ErrPCAPMagic
		}
	}
	major := order.Uint16(header[4:6])
	minor := order.Uint16(header[6:8])
	if major != 2 || minor != 4 {
		return nil, fmt.Errorf("unsupported pcap version %d.%d", major, minor)
	}
	snapLength := order.Uint32(header[16:20])
	linkType := order.Uint32(header[20:24])
	if linkType != 1 {
		return nil, fmt.Errorf("%w: %d", ErrPCAPLinkType, linkType)
	}
	if maxPacket == 0 {
		maxPacket = 1 << 20
	}
	if snapLength == 0 || snapLength > maxPacket {
		return nil, fmt.Errorf("pcap snap length %d exceeds limit", snapLength)
	}
	return &PCAPReader{
		reader:    buffered,
		order:     order,
		nanos:     nanos,
		snapLen:   snapLength,
		linkType:  linkType,
		maxPacket: maxPacket,
	}, nil
}

func (p *PCAPReader) Next(ctx context.Context) (CapturedFrame, error) {
	if err := ctx.Err(); err != nil {
		return CapturedFrame{}, err
	}
	header := make([]byte, 16)
	if _, err := io.ReadFull(p.reader, header); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return CapturedFrame{}, io.EOF
		}
		return CapturedFrame{}, fmt.Errorf("read packet header: %w", err)
	}
	seconds := p.order.Uint32(header[0:4])
	fraction := p.order.Uint32(header[4:8])
	captured := p.order.Uint32(header[8:12])
	wireLength := p.order.Uint32(header[12:16])
	if captured > p.snapLen || captured > p.maxPacket {
		return CapturedFrame{}, fmt.Errorf(
			"captured packet length %d exceeds configured bounds",
			captured,
		)
	}
	if wireLength < captured {
		return CapturedFrame{}, errors.New("wire length is less than capture length")
	}
	data := make([]byte, captured)
	if _, err := io.ReadFull(p.reader, data); err != nil {
		return CapturedFrame{}, fmt.Errorf("read packet data: %w", err)
	}
	nanoseconds := int64(fraction) * int64(time.Microsecond)
	if p.nanos {
		nanoseconds = int64(fraction)
	}
	if nanoseconds >= int64(time.Second) {
		return CapturedFrame{}, errors.New("pcap timestamp fraction is out of range")
	}
	return CapturedFrame{
		Timestamp:  time.Unix(int64(seconds), nanoseconds).UTC(),
		Captured:   captured,
		WireLength: wireLength,
		Data:       data,
	}, nil
}

func (p *PCAPReader) SnapLength() uint32 {
	return p.snapLen
}

func (p *PCAPReader) LinkType() uint32 {
	return p.linkType
}
