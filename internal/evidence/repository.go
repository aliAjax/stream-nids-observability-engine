package evidence

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"
)

var ErrEvidenceLimit = errors.New("evidence limit reached")

type Repository interface {
	Put(context.Context, Finding) error
	List(context.Context, Query) ([]Finding, error)
	Get(context.Context, string) (Finding, error)
	Count(context.Context) (int, error)
	Prune(context.Context, time.Time) (int, error)
}
type MemoryRepository struct {
	mu    sync.RWMutex
	items []Finding
	byID  map[string]int
	max   int
}

func NewMemoryRepository(max int) *MemoryRepository {
	return &MemoryRepository{byID: map[string]int{}, max: max}
}
func (r *MemoryRepository) Put(ctx context.Context, f Finding) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.items) >= r.max {
		return ErrEvidenceLimit
	}
	if f.ID == "" {
		return fmt.Errorf("finding id is required")
	}
	if _, ok := r.byID[f.ID]; ok {
		return nil
	}
	f.Tags = cloneTags(f.Tags)
	r.byID[f.ID] = len(r.items)
	r.items = append(r.items, f)
	return nil
}
func (r *MemoryRepository) List(ctx context.Context, q Query) ([]Finding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []Finding{}
	for _, f := range r.items {
		if q.FlowKey != "" && f.FlowKey != q.FlowKey {
			continue
		}
		if q.RuleID != "" && f.RuleID != q.RuleID {
			continue
		}
		if !q.Since.IsZero() && f.Timestamp.Before(q.Since) {
			continue
		}
		f.Tags = cloneTags(f.Tags)
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Timestamp.After(out[j].Timestamp) })
	if q.Limit > 0 && len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out, nil
}
func (r *MemoryRepository) Get(ctx context.Context, id string) (Finding, error) {
	if err := ctx.Err(); err != nil {
		return Finding{}, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	i, ok := r.byID[id]
	if !ok {
		return Finding{}, fmt.Errorf("finding %s not found", id)
	}
	return r.items[i], nil
}
func (r *MemoryRepository) Count(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.items), nil
}
func (r *MemoryRepository) Prune(ctx context.Context, before time.Time) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	kept := r.items[:0]
	removed := 0
	for _, f := range r.items {
		if f.Timestamp.Before(before) {
			removed++
			continue
		}
		kept = append(kept, f)
	}
	r.items = kept
	r.byID = map[string]int{}
	for i, f := range r.items {
		r.byID[f.ID] = i
	}
	return removed, nil
}
func cloneTags(in map[string]string) map[string]string {
	var out map[string]string
	if in == nil {
		return out
	}
	out = map[string]string{}
	for k, v := range in {
		out[k] = v
	}
	return out
}
