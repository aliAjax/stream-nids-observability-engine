package rule

import (
	"context"
	"errors"
	"fmt"
	"time"
)

type Service struct {
	repository Repository
	compiler   *Compiler
	now        func() time.Time
}

func NewService(repository Repository, compiler *Compiler, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{repository: repository, compiler: compiler, now: now}
}

func (s *Service) Create(
	ctx context.Context,
	rules []Definition,
	actor string,
	reason string,
) (Version, []ValidationIssue, error) {
	if actor == "" || reason == "" {
		return Version{}, nil, errors.New("actor and reason are required")
	}
	issues := s.compiler.Validate(rules)
	if len(issues) > 0 {
		return Version{}, issues, nil
	}
	version, err := s.repository.CreateDraft(ctx, rules, actor, reason, s.now())
	if err != nil {
		return Version{}, nil, fmt.Errorf("create rule draft: %w", err)
	}
	return version, nil, nil
}

func (s *Service) Publish(
	ctx context.Context,
	version uint64,
	actor string,
	reason string,
) (Version, error) {
	draft, err := s.repository.Get(ctx, version)
	if err != nil {
		return Version{}, fmt.Errorf("load rule draft: %w", err)
	}
	if _, issues := s.compiler.Compile(draft.Number, draft.Rules, s.now()); len(issues) > 0 {
		return Version{}, fmt.Errorf("draft no longer compiles: %v", issues)
	}
	published, err := s.repository.Publish(ctx, version, actor, reason, s.now())
	if err != nil {
		return Version{}, fmt.Errorf("publish rule draft: %w", err)
	}
	return published, nil
}
