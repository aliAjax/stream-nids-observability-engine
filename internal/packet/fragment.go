package packet

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"
)

var ErrFragmentConflict = errors.New("overlapping fragments contain conflicting bytes")

type FragmentKey struct {
	Source      netip.Addr
	Destination netip.Addr
	Protocol    IPProtocol
	ID          uint32
}
type piece struct {
	offset int
	data   []byte
	more   bool
}
type fragmentSet struct {
	created time.Time
	updated time.Time
	pieces  []piece
	total   int
}
type FragmentAssembler struct {
	mu       sync.Mutex
	sets     map[FragmentKey]*fragmentSet
	maxSets  int
	maxBytes int
	timeout  time.Duration
}

func NewFragmentAssembler(maxSets, maxBytes int, timeout time.Duration) *FragmentAssembler {
	return &FragmentAssembler{sets: map[FragmentKey]*fragmentSet{}, maxSets: maxSets, maxBytes: maxBytes, timeout: timeout}
}
func (a *FragmentAssembler) Add(p Packet) ([]byte, bool, error) {
	if p.IP.FragmentOffset == 0 && !p.IP.MoreFragments {
		return append([]byte(nil), p.Payload...), true, nil
	}
	key := FragmentKey{p.IP.Source, p.IP.Destination, p.IP.Protocol, p.IP.ID}
	a.mu.Lock()
	defer a.mu.Unlock()
	set := a.sets[key]
	if set == nil {
		if len(a.sets) >= a.maxSets {
			return nil, false, fmt.Errorf("fragment table full")
		}
		set = &fragmentSet{created: p.Timestamp, updated: p.Timestamp, total: -1}
		a.sets[key] = set
	}
	set.updated = p.Timestamp
	newPiece := piece{offset: int(p.IP.FragmentOffset), data: append([]byte(nil), p.Payload...), more: p.IP.MoreFragments}
	if newPiece.offset+len(newPiece.data) > a.maxBytes {
		delete(a.sets, key)
		return nil, false, fmt.Errorf("fragmented datagram exceeds limit")
	}
	for _, old := range set.pieces {
		start := max(old.offset, newPiece.offset)
		end := min(old.offset+len(old.data), newPiece.offset+len(newPiece.data))
		for i := start; i < end; i++ {
			if old.data[i-old.offset] != newPiece.data[i-newPiece.offset] {
				delete(a.sets, key)
				return nil, false, ErrFragmentConflict
			}
		}
	}
	set.pieces = append(set.pieces, newPiece)
	if !newPiece.more {
		set.total = newPiece.offset + len(newPiece.data)
	}
	if set.total < 0 {
		return nil, false, nil
	}
	sort.Slice(set.pieces, func(i, j int) bool { return set.pieces[i].offset < set.pieces[j].offset })
	out := make([]byte, set.total)
	filled := make([]bool, set.total)
	for _, part := range set.pieces {
		for i, b := range part.data {
			at := part.offset + i
			if at >= len(out) {
				continue
			}
			out[at] = b
			filled[at] = true
		}
	}
	for _, ok := range filled {
		if !ok {
			return nil, false, nil
		}
	}
	delete(a.sets, key)
	return out, true, nil
}
func (a *FragmentAssembler) Sweep(now time.Time) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for key, set := range a.sets {
		if now.Sub(set.updated) > a.timeout {
			delete(a.sets, key)
			n++
		}
	}
	return n
}
func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
