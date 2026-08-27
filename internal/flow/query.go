package flow

import (
	"net/netip"
	"sort"
	"time"
)

type Query struct {
	Address     netip.Addr
	Application string
	State       TCPState
	Since       time.Time
	Limit       int
}

func (t *Table) Query(query Query) []Record {
	t.mu.RLock()
	defer t.mu.RUnlock()
	items := make([]Record, 0)
	for _, item := range t.items {
		record := item.record
		if query.Address.IsValid() &&
			record.Key.A.Address != query.Address &&
			record.Key.B.Address != query.Address {
			continue
		}
		if query.Application != "" && record.Application != query.Application {
			continue
		}
		if query.State != "" && record.State != query.State {
			continue
		}
		if !query.Since.IsZero() && record.LastSeen.Before(query.Since) {
			continue
		}
		items = append(items, record.Snapshot())
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].LastSeen.After(items[j].LastSeen)
	})
	if query.Limit > 0 && len(items) > query.Limit {
		items = items[:query.Limit]
	}
	return items
}
