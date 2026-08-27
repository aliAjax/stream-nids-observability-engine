package rule

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	ErrVersionNotFound    = errors.New("rule version not found")
	ErrVersionConflict    = errors.New("rule version conflict")
	ErrNoPublishedVersion = errors.New("no published rule version")
)

type Repository interface {
	CreateDraft(context.Context, []Definition, string, string, time.Time) (Version, error)
	Get(context.Context, uint64) (Version, error)
	List(context.Context) ([]Version, error)
	Publish(context.Context, uint64, string, string, time.Time) (Version, error)
	Archive(context.Context, uint64, string, string, time.Time) (Version, error)
	Published(context.Context) (Version, error)
}
type MemoryRepository struct {
	mu        sync.RWMutex
	versions  []Version
	published uint64
}

func NewMemoryRepository() *MemoryRepository { return &MemoryRepository{} }
func (r *MemoryRepository) CreateDraft(ctx context.Context, defs []Definition, actor, reason string, at time.Time) (Version, error) {
	if err := ctx.Err(); err != nil {
		return Version{}, err
	}
	body, err := json.Marshal(defs)
	if err != nil {
		return Version{}, fmt.Errorf("encode rules: %w", err)
	}
	sum := sha256.Sum256(body)
	r.mu.Lock()
	defer r.mu.Unlock()
	v := Version{Number: uint64(len(r.versions) + 1), Status: StatusDraft, Rules: cloneDefinitions(defs), CreatedAt: at.UTC(), Actor: actor, Reason: reason, Digest: hex.EncodeToString(sum[:])}
	r.versions = append(r.versions, v)
	return cloneVersion(v), nil
}
func (r *MemoryRepository) Get(ctx context.Context, n uint64) (Version, error) {
	if err := ctx.Err(); err != nil {
		return Version{}, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if n == 0 || n > uint64(len(r.versions)) {
		return Version{}, ErrVersionNotFound
	}
	return cloneVersion(r.versions[n-1]), nil
}
func (r *MemoryRepository) List(ctx context.Context) ([]Version, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Version, len(r.versions))
	for i, v := range r.versions {
		out[i] = cloneVersion(v)
	}
	return out, nil
}
func (r *MemoryRepository) Publish(ctx context.Context, n uint64, actor, reason string, at time.Time) (Version, error) {
	if err := ctx.Err(); err != nil {
		return Version{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if n == 0 || n > uint64(len(r.versions)) {
		return Version{}, ErrVersionNotFound
	}
	v := &r.versions[n-1]
	if v.Status != StatusDraft {
		return Version{}, ErrVersionConflict
	}
	if r.published > 0 {
		old := &r.versions[r.published-1]
		old.Status = StatusArchived
	}
	v.Status = StatusPublished
	t := at.UTC()
	v.PublishedAt = &t
	v.Actor = actor
	v.Reason = reason
	r.published = n
	return cloneVersion(*v), nil
}
func (r *MemoryRepository) Archive(ctx context.Context, n uint64, actor, reason string, at time.Time) (Version, error) {
	if err := ctx.Err(); err != nil {
		return Version{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if n == 0 || n > uint64(len(r.versions)) {
		return Version{}, ErrVersionNotFound
	}
	v := &r.versions[n-1]
	v.Status = StatusArchived
	v.Actor = actor
	v.Reason = reason
	if r.published == n {
		r.published = 0
	}
	return cloneVersion(*v), nil
}
func (r *MemoryRepository) Published(ctx context.Context) (Version, error) {
	if err := ctx.Err(); err != nil {
		return Version{}, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.published == 0 {
		return Version{}, ErrNoPublishedVersion
	}
	return cloneVersion(r.versions[r.published-1]), nil
}
func cloneDefinitions(in []Definition) []Definition {
	out := make([]Definition, len(in))
	for i, d := range in {
		out[i] = d
		out[i].SourceCIDRs = append([]string(nil), d.SourceCIDRs...)
		out[i].DestinationCIDRs = append([]string(nil), d.DestinationCIDRs...)
		out[i].SourcePorts = append([]PortRange(nil), d.SourcePorts...)
		out[i].DestinationPorts = append([]PortRange(nil), d.DestinationPorts...)
		out[i].Tags = map[string]string{}
		for k, v := range d.Tags {
			out[i].Tags[k] = v
		}
	}
	return out
}
func cloneVersion(v Version) Version {
	v.Rules = cloneDefinitions(v.Rules)
	if v.PublishedAt != nil {
		t := *v.PublishedAt
		v.PublishedAt = &t
	}
	return v
}
