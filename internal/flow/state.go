package flow

import (
	"github.com/enterprise-labs/stream-nids-engine/internal/packet"
	"time"
)

type TCPState string

const (
	TCPNew         TCPState = "new"
	TCPSyn         TCPState = "syn"
	TCPEstablished TCPState = "established"
	TCPClosing     TCPState = "closing"
	TCPClosed      TCPState = "closed"
	TCPReset       TCPState = "reset"
)

type DirectionStats struct {
	Packets      uint64 `json:"packets"`
	Bytes        uint64 `json:"bytes"`
	PayloadBytes uint64 `json:"payload_bytes"`
	Retransmits  uint64 `json:"retransmits"`
	Gaps         uint64 `json:"gaps"`
}
type Record struct {
	Key         Key               `json:"key"`
	State       TCPState          `json:"state"`
	CreatedAt   time.Time         `json:"created_at"`
	LastSeen    time.Time         `json:"last_seen"`
	AToB        DirectionStats    `json:"a_to_b"`
	BToA        DirectionStats    `json:"b_to_a"`
	Application string            `json:"application,omitempty"`
	ClosedAt    *time.Time        `json:"closed_at,omitempty"`
	Tags        map[string]string `json:"tags,omitempty"`
	Payload     []byte            `json:"payload,omitempty"`
	streamA     *Reassembler
	streamB     *Reassembler
}

func newRecord(key Key, at time.Time, limit int) *Record {
	return &Record{Key: key, State: TCPNew, CreatedAt: at, LastSeen: at, Tags: map[string]string{}, streamA: NewReassembler(limit), streamB: NewReassembler(limit)}
}
func (r *Record) Update(p packet.Packet, direction Direction) ([]byte, error) {
	r.Payload = p.Payload
	r.LastSeen = p.Timestamp
	stats := &r.AToB
	stream := r.streamA
	if direction == BToA {
		stats = &r.BToA
		stream = r.streamB
	}
	stats.Packets++
	stats.Bytes += uint64(p.WireLength)
	stats.PayloadBytes += uint64(len(p.Payload))
	if p.TCP == nil {
		return append([]byte(nil), p.Payload...), nil
	}
	flags := p.TCP.Flags
	switch {
	case flags.RST:
		r.State = TCPReset
		t := p.Timestamp
		r.ClosedAt = &t
	case flags.SYN && !flags.ACK:
		r.State = TCPSyn
	case flags.SYN && flags.ACK:
		r.State = TCPSyn
	case flags.ACK && (r.State == TCPSyn || r.State == TCPNew):
		r.State = TCPEstablished
	case flags.FIN:
		r.State = TCPClosing
		if r.ClosedAt == nil {
			t := p.Timestamp
			r.ClosedAt = &t
		}
	}
	beforeDelivered, _, beforeGaps, beforeDup := stream.Stats()
	out, err := stream.Push(p.TCP.Sequence, p.Payload)
	delivered, _, gaps, dup := stream.Stats()
	_ = delivered - beforeDelivered
	stats.Gaps += gaps - beforeGaps
	stats.Retransmits += dup - beforeDup
	return out, err
}
func (r *Record) Snapshot() Record {
	copy := *r
	copy.Tags = map[string]string{}
	for k, v := range r.Tags {
		copy.Tags[k] = v
	}
	copy.streamA = nil
	copy.streamB = nil
	return copy
}
