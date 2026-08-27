package httpapi

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/enterprise-labs/stream-nids-engine/internal/detection"
	"github.com/enterprise-labs/stream-nids-engine/internal/evidence"
	"github.com/enterprise-labs/stream-nids-engine/internal/flow"
	"github.com/enterprise-labs/stream-nids-engine/internal/packet"
	"github.com/enterprise-labs/stream-nids-engine/internal/platform/metrics"
	"github.com/enterprise-labs/stream-nids-engine/internal/rule"
)

type Dependencies struct {
	Decoder        *packet.Decoder
	Engine         *detection.Engine
	Flows          *flow.Table
	Rules          rule.Repository
	Compiler       *rule.Compiler
	Evidence       evidence.Repository
	Metrics        *metrics.Registry
	Logger         *slog.Logger
	APIKey         string
	MaxBodyBytes   int64
	RequestTimeout time.Duration
	RatePerMinute  int
	StartedAt      time.Time
}

type Server struct {
	deps    Dependencies
	mux     *http.ServeMux
	handler http.Handler
	limiter *rateLimiter
}

func New(deps Dependencies) *Server {
	server := &Server{
		deps: deps,
		mux:  http.NewServeMux(),
		limiter: newRateLimiter(
			deps.RatePerMinute,
			time.Minute,
		),
	}
	server.routes()
	server.handler = server.middleware(server.mux)
	return server
}

func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /readyz", s.handleReady)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	s.mux.HandleFunc("GET /v1/status", s.handleStatus)
	s.mux.HandleFunc("POST /v1/rules/validate", s.handleValidateRules)
	s.mux.HandleFunc("POST /v1/rule-versions", s.handleCreateRuleVersion)
	s.mux.HandleFunc("GET /v1/rule-versions", s.handleListRuleVersions)
	s.mux.HandleFunc("GET /v1/rule-versions/{version}", s.handleGetRuleVersion)
	s.mux.HandleFunc("POST /v1/rule-versions/{version}/publish", s.handlePublishRuleVersion)
	s.mux.HandleFunc("POST /v1/rule-versions/{version}/archive", s.handleArchiveRuleVersion)
	s.mux.HandleFunc("POST /v1/packets", s.handleIngestPacket)
	s.mux.HandleFunc("POST /v1/packets/batch", s.handleIngestBatch)
	s.mux.HandleFunc("GET /v1/flows", s.handleListFlows)
	s.mux.HandleFunc("GET /v1/findings", s.handleListFindings)
	s.mux.HandleFunc("GET /v1/findings/{id}", s.handleGetFinding)
}
