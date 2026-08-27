package bootstrap

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	httpapi "github.com/enterprise-labs/stream-nids-engine/internal/api/http"
	"github.com/enterprise-labs/stream-nids-engine/internal/detection"
	"github.com/enterprise-labs/stream-nids-engine/internal/evidence"
	"github.com/enterprise-labs/stream-nids-engine/internal/flow"
	"github.com/enterprise-labs/stream-nids-engine/internal/packet"
	"github.com/enterprise-labs/stream-nids-engine/internal/platform/config"
	"github.com/enterprise-labs/stream-nids-engine/internal/platform/metrics"
	"github.com/enterprise-labs/stream-nids-engine/internal/rule"
	"github.com/enterprise-labs/stream-nids-engine/internal/worker"
)

type App struct {
	Config    config.Config
	Logger    *slog.Logger
	HTTP      *http.Server
	Rules     rule.Repository
	Evidence  evidence.Repository
	Flows     *flow.Table
	Fragments *packet.FragmentAssembler
	Metrics   *metrics.Registry
	Retention *worker.Retention
}

func New(cfg config.Config, logger *slog.Logger) (*App, error) {
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("validate configuration: %w", err)
	}
	registry := metrics.New()
	flowTable := flow.NewTable(
		cfg.MaxFlows,
		cfg.MaxStreamBytes,
		cfg.FlowIdleTimeout,
	)
	fragments := packet.NewFragmentAssembler(
		1024,
		cfg.MaxStreamBytes,
		30*time.Second,
	)
	rules := rule.NewMemoryRepository()
	evidenceRepository := evidence.NewMemoryRepository(cfg.MaxEvidence)
	decoder := packet.NewDecoder(65535)
	engine := detection.NewEngine(
		flowTable,
		fragments,
		rules,
		evidenceRepository,
	)
	api := httpapi.New(httpapi.Dependencies{
		Decoder:        decoder,
		Engine:         engine,
		Flows:          flowTable,
		Rules:          rules,
		Compiler:       rule.NewCompiler(),
		Evidence:       evidenceRepository,
		Metrics:        registry,
		Logger:         logger,
		APIKey:         cfg.APIKey,
		MaxBodyBytes:   cfg.MaxBodyBytes,
		RequestTimeout: cfg.RequestTimeout,
		RatePerMinute:  cfg.RateLimitPerMin,
		StartedAt:      time.Now().UTC(),
	})
	retentionWorker := &worker.Retention{
		Evidence:  evidenceRepository,
		Flows:     flowTable,
		Fragments: fragments,
		Interval:  cfg.RetentionInterval,
		Logger:    logger,
		Keep:      24 * time.Hour,
	}
	return &App{
		Config: cfg,
		Logger: logger,
		HTTP: &http.Server{
			Addr:              cfg.HTTPAddress,
			Handler:           api.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		},
		Rules:     rules,
		Evidence:  evidenceRepository,
		Flows:     flowTable,
		Fragments: fragments,
		Metrics:   registry,
		Retention: retentionWorker,
	}, nil
}

func (a *App) Seed(ctx context.Context) error {
	definition := rule.Definition{
		ID:             "http-admin-probe",
		Name:           "suspicious admin path probe",
		Description:    "detect requests for a protected administrative path",
		Protocol:       rule.ProtocolHTTP,
		Direction:      rule.DirectionAny,
		HTTPMethod:     "GET",
		HTTPPathPrefix: "/admin",
		Action:         rule.ActionAlert,
		Severity:       7,
		Enabled:        true,
		Tags: map[string]string{
			"category": "initial-access",
		},
	}
	version, err := a.Rules.CreateDraft(
		ctx,
		[]rule.Definition{definition},
		"bootstrap",
		"install deterministic smoke-test rule",
		time.Now(),
	)
	if err != nil {
		return fmt.Errorf("seed rule version: %w", err)
	}
	if _, err := a.Rules.Publish(
		ctx,
		version.Number,
		"bootstrap",
		"activate initial rules",
		time.Now(),
	); err != nil {
		return fmt.Errorf("publish seed rules: %w", err)
	}
	return nil
}

func (a *App) Run(ctx context.Context) error {
	workerContext, cancelWorker := context.WithCancel(ctx)
	defer cancelWorker()
	go a.Retention.Run(workerContext)
	serverError := make(chan error, 1)
	go func() {
		a.Logger.Info("HTTP server listening", "address", a.Config.HTTPAddress)
		if err := a.HTTP.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			serverError <- err
		}
		close(serverError)
	}()
	select {
	case <-ctx.Done():
	case err := <-serverError:
		if err != nil {
			return fmt.Errorf("serve HTTP: %w", err)
		}
	}
	shutdownContext, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := a.HTTP.Shutdown(shutdownContext); err != nil {
		return fmt.Errorf("shutdown HTTP server: %w", err)
	}
	return nil
}

func newShutdownContext() (context.Context, context.CancelFunc) {
	return context.WithCancel(context.Background())
}
