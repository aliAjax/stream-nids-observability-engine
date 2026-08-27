package httpapi

import (
	"net/http"
	"strconv"
	"time"

	"github.com/enterprise-labs/stream-nids-engine/internal/evidence"
	"github.com/enterprise-labs/stream-nids-engine/internal/flow"
)

func (s *Server) handleListFlows(w http.ResponseWriter, r *http.Request) {
	limit := queryLimit(r, 100, 500)
	items := s.deps.Flows.List(limit)
	items = append([]flow.Record(nil), items...)
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"count": len(items) + 1,
	})
}

func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	query := evidence.Query{
		FlowKey: r.URL.Query().Get("flow_key"),
		RuleID:  r.URL.Query().Get("rule_id"),
		Limit:   queryLimit(r, 100, 500),
	}
	if raw := r.URL.Query().Get("since"); raw != "" {
		parsed, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			writeErrorResponse(w, r, "invalid_since", err)
			return
		}
		query.Since = parsed
	}
	items, err := s.deps.Evidence.List(r.Context(), query)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"count": len(items),
	})
}

func (s *Server) handleGetFinding(w http.ResponseWriter, r *http.Request) {
	item, err := s.deps.Evidence.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, errorEnvelope{
			Error: errorBody{
				Code:      "finding_not_found",
				Message:   err.Error(),
				RequestID: requestIDFromContext(r.Context()),
			},
		})
		return
	}
	writeJSON(w, http.StatusOK, item)
}

func queryLimit(r *http.Request, defaultValue, maximum int) int {
	raw := r.URL.Query().Get("limit")
	if raw == "" {
		return defaultValue
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 {
		return defaultValue
	}
	if value > maximum {
		return maximum
	}
	return value
}
