package detection

import (
	"sync"
	"time"
)

type thresholdKey struct {
	ruleID  string
	flowKey string
}

type thresholdWindow struct {
	started time.Time
	count   int
}

type thresholdTracker struct {
	mu      sync.Mutex
	windows map[thresholdKey]thresholdWindow
}

func newThresholdTracker() *thresholdTracker {
	return &thresholdTracker{windows: make(map[thresholdKey]thresholdWindow)}
}

func (t *thresholdTracker) Observe(
	ruleID string,
	flowKey string,
	at time.Time,
	count int,
	window time.Duration,
) bool {
	if count <= 1 {
		return true
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	key := thresholdKey{ruleID: ruleID, flowKey: flowKey}
	current := t.windows[key]
	if current.started.IsZero() || at.Sub(current.started) >= window {
		current = thresholdWindow{started: at}
	}
	current.count++
	t.windows[key] = current
	return current.count >= count
}

func (t *thresholdTracker) Sweep(now time.Time, maximumAge time.Duration) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	removed := 0
	for key, current := range t.windows {
		if now.Sub(current.started) > maximumAge {
			delete(t.windows, key)
			removed++
		}
	}
	return removed
}
