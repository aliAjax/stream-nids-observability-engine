package flow

import (
	"errors"
	"sort"
)

var ErrStreamLimit = errors.New("stream byte limit exceeded")

type Segment struct {
	Sequence uint32
	Data     []byte
}
type Reassembler struct {
	initialized bool
	next        uint32
	pending     map[uint32][]byte
	buffered    int
	delivered   int
	limit       int
	gaps        uint64
	duplicates  uint64
}

func NewReassembler(limit int) *Reassembler {
	return &Reassembler{pending: map[uint32][]byte{}, limit: limit}
}
func (r *Reassembler) Push(seq uint32, data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if !r.initialized {
		r.initialized = true
		r.next = seq
	}
	end := seq + uint32(len(data))
	if sequenceLE(end, r.next) {
		r.duplicates++
		return nil, nil
	}
	if sequenceLT(seq, r.next) {
		cut := int(r.next - seq)
		seq = r.next
		data = data[cut:]
	}
	if seq == r.next {
		return r.deliver(data)
	}
	if old, ok := r.pending[seq]; ok {
		if len(old) >= len(data) {
			r.duplicates++
			return nil, nil
		}
		r.buffered -= len(old)
	}
	if r.buffered+len(data) > r.limit {
		return nil, ErrStreamLimit
	}
	r.pending[seq] = append([]byte(nil), data...)
	r.buffered += len(data)
	r.gaps++
	return nil, nil
}
func (r *Reassembler) deliver(data []byte) ([]byte, error) {
	out := append([]byte(nil), data...)
	r.next += uint32(len(data))
	r.delivered += len(data)
	for {
		part, ok := r.pending[r.next]
		if !ok {
			break
		}
		delete(r.pending, r.next)
		r.buffered -= len(part)
		out = append(out, part...)
		r.next += uint32(len(part))
		r.delivered += len(part)
	}
	if r.delivered+r.buffered > r.limit {
		return nil, ErrStreamLimit
	}
	return out, nil
}
func (r *Reassembler) Pending() []Segment {
	items := make([]Segment, 0, len(r.pending))
	for seq, data := range r.pending {
		items = append(items, Segment{seq, append([]byte(nil), data...)})
	}
	sort.Slice(items, func(i, j int) bool { return sequenceLT(items[i].Sequence, items[j].Sequence) })
	return items
}
func (r *Reassembler) Stats() (delivered, buffered int, gaps, duplicates uint64) {
	return r.delivered, r.buffered, r.gaps, r.duplicates
}
func sequenceLT(a, b uint32) bool { return int32(a-b) < 0 }
func sequenceLE(a, b uint32) bool { return a == b || sequenceLT(a, b) }
