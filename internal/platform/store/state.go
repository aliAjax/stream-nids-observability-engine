package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type State struct {
	mu   sync.Mutex
	Path string
	Data map[string]json.RawMessage
}

func New(path string) *State { return &State{Path: path, Data: map[string]json.RawMessage{}} }
func (s *State) Load(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := os.ReadFile(s.Path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read state: %w", err)
	}
	if len(b) == 0 {
		return nil
	}
	if err := json.Unmarshal(b, &s.Data); err != nil {
		return fmt.Errorf("decode state: %w", err)
	}
	return nil
}
func (s *State) Put(ctx context.Context, key string, value any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	b, err := json.Marshal(value)
	if err != nil {
		return fmt.Errorf("encode state: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Data[key] = b
	return s.flushLocked()
}
func (s *State) flushLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0755); err != nil {
		return fmt.Errorf("state directory: %w", err)
	}
	tmp := s.Path + ".tmp"
	b, err := json.MarshalIndent(s.Data, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return fmt.Errorf("write state: %w", err)
	}
	if err := os.Rename(tmp, s.Path); err != nil {
		return fmt.Errorf("replace state: %w", err)
	}
	return nil
}
func (s *State) Snapshot(ctx context.Context) map[string]json.RawMessage {
	_ = ctx
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]json.RawMessage{}
	for k, v := range s.Data {
		out[k] = append([]byte(nil), v...)
	}
	return out
}
func _now() time.Time { return time.Now().UTC() }
