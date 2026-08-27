package metrics

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

type Registry struct {
	mu       sync.RWMutex
	counters map[string]*atomic.Uint64
	gauges   map[string]*atomic.Int64
}

func New() *Registry {
	return &Registry{counters: map[string]*atomic.Uint64{}, gauges: map[string]*atomic.Int64{}}
}
func valid(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		if !(r == '_' || r == ':' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}
func (r *Registry) Counter(name string) *atomic.Uint64 {
	if !valid(name) {
		panic("invalid metric name")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if c := r.counters[name]; c != nil {
		return c
	}
	c := &atomic.Uint64{}
	r.counters[name] = c
	return c
}
func (r *Registry) Gauge(name string) *atomic.Int64 {
	if !valid(name) {
		panic("invalid metric name")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if g := r.gauges[name]; g != nil {
		return g
	}
	g := &atomic.Int64{}
	r.gauges[name] = g
	return g
}
func (r *Registry) Prometheus() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.counters)+len(r.gauges))
	for n := range r.counters {
		names = append(names, n)
	}
	for n := range r.gauges {
		names = append(names, n)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		if c := r.counters[n]; c != nil {
			fmt.Fprintf(&b, "# TYPE %s counter\n%s %d\n", n, n, c.Load())
		} else {
			g := r.gauges[n]
			fmt.Fprintf(&b, "# TYPE %s gauge\n%s %d\n", n, n, g.Load())
		}
	}
	return b.String()
}
