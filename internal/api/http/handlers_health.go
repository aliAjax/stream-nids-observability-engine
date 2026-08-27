package httpapi

import (
	"net/http"
	"time"
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"time":   time.Now().UTC(),
	})
}

func (s *Server) handleReady(w http.ResponseWriter, r *http.Request) {
	status := http.StatusOK
	body := map[string]any{
		"status": "ready",
		"checks": map[string]string{
			"decoder":   "ready",
			"flowTable": "ready",
			"rules":     "ready",
			"evidence":  "ready",
		},
	}
	if s.deps.Decoder == nil || s.deps.Engine == nil {
		status = http.StatusServiceUnavailable
		body["status"] = "not_ready"
	}
	writeJSON(w, status, body)
}

func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	_, _ = w.Write([]byte(s.deps.Metrics.Prometheus()))
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	active, evicted := s.deps.Flows.Stats()
	findings, err := s.deps.Evidence.Count(r.Context())
	if err != nil {
		writeError(w, r, err)
		return
	}
	versions, err := s.deps.Rules.List(r.Context())
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"uptimeSeconds": int64(time.Since(s.deps.StartedAt).Seconds()),
		"activeFlows":   active,
		"evictedFlows":  evicted,
		"findings":      findings,
		"ruleVersions":  len(versions),
	})
}
