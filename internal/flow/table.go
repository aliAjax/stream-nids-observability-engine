package flow

import (
	"container/list"
	"errors"
	"github.com/enterprise-labs/stream-nids-engine/internal/packet"
	"sort"
	"sync"
	"time"
)

var ErrCapacity = errors.New("flow table capacity reached")

type entry struct {
	record  *Record
	element *list.Element
}
type Table struct {
	mu          sync.RWMutex
	items       map[Key]*entry
	lru         *list.List
	max         int
	streamLimit int
	idle        time.Duration
	evicted     uint64
}

func NewTable(max, streamLimit int, idle time.Duration) *Table {
	return &Table{items: map[Key]*entry{}, lru: list.New(), max: max, streamLimit: streamLimit, idle: idle}
}
func (t *Table) Observe(p packet.Packet) (Record, []byte, error) {
	key, dir, err := FromPacket(p)
	if err != nil {
		return Record{}, nil, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	item := t.items[key]
	if item == nil {
		if len(t.items) >= t.max {
			if !t.evictClosedOrOld(p.Timestamp) {
				return Record{}, nil, ErrCapacity
			}
		}
		r := newRecord(key, p.Timestamp, t.streamLimit)
		item = &entry{record: r}
		item.element = t.lru.PushFront(key)
		t.items[key] = item
	} else {
		t.lru.MoveToFront(item.element)
	}
	stream, err := item.record.Update(p, dir)
	return item.record.Snapshot(), stream, err
}
func (t *Table) evictClosedOrOld(now time.Time) bool {
	for e := t.lru.Back(); e != nil; e = e.Prev() {
		key := e.Value.(Key)
		item := t.items[key]
		if item.record.ClosedAt != nil || now.Sub(item.record.LastSeen) > t.idle {
			delete(t.items, key)
			t.lru.Remove(e)
			t.evicted++
			return true
		}
	}
	return false
}
func (t *Table) Sweep(now time.Time) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	removed := 0
	for e := t.lru.Back(); e != nil; {
		prev := e.Prev()
		key := e.Value.(Key)
		if now.Sub(t.items[key].record.LastSeen) > t.idle {
			delete(t.items, key)
			t.lru.Remove(e)
			removed++
			t.evicted++
		}
		e = prev
	}
	return removed
}
func (t *Table) List(limit int) []Record {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]Record, 0, len(t.items))
	for _, item := range t.items {
		out = append(out, item.record.Snapshot())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
func (t *Table) Get(key Key) (Record, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	item := t.items[key]
	if item == nil {
		return Record{}, false
	}
	return item.record.Snapshot(), true
}
func (t *Table) Stats() (active int, evicted uint64) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.items), t.evicted
}
