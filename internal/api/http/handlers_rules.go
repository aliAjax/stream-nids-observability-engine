package httpapi

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/enterprise-labs/stream-nids-engine/internal/rule"
)

type ruleSetRequest struct {
	Rules  []rule.Definition `json:"rules"`
	Actor  string            `json:"actor"`
	Reason string            `json:"reason"`
}

type transitionRequest struct {
	Actor  string `json:"actor"`
	Reason string `json:"reason"`
}

func (s *Server) handleValidateRules(w http.ResponseWriter, r *http.Request) {
	var request ruleSetRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeJSON(w, http.StatusBadRequest, errorEnvelope{
			Error: errorBody{
				Code:      "invalid_json",
				Message:   err.Error(),
				RequestID: requestIDFromContext(r.Context()),
			},
		})
		return
	}
	issues := s.deps.Compiler.Validate(request.Rules)
	writeJSON(w, http.StatusOK, map[string]any{
		"valid":  len(issues) == 0,
		"issues": issues,
	})
}

func (s *Server) handleCreateRuleVersion(w http.ResponseWriter, r *http.Request) {
	var request ruleSetRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeErrorResponse(w, r, "invalid_json", err)
		return
	}
	if request.Actor == "" || request.Reason == "" {
		writeErrorResponse(
			w,
			r,
			"validation",
			errors.New("actor and reason are required"),
		)
		return
	}
	issues := s.deps.Compiler.Validate(request.Rules)
	if len(issues) > 0 {
		fields := make(map[string]string, len(issues))
		for _, issue := range issues {
			fields[issue.Field] = issue.Message
		}
		writeJSON(w, http.StatusUnprocessableEntity, errorEnvelope{
			Error: errorBody{
				Code:      "rule_validation",
				Message:   "rule set is invalid",
				RequestID: requestIDFromContext(r.Context()),
				Fields:    fields,
			},
		})
		return
	}
	version, err := s.deps.Rules.CreateDraft(
		r.Context(),
		request.Rules,
		request.Actor,
		request.Reason,
		time.Now(),
	)
	if err != nil {
		writeError(w, r, err)
		return
	}
	s.deps.Metrics.Counter("nids_rule_versions_total").Add(1)
	writeJSON(w, http.StatusCreated, version)
}

func (s *Server) handleListRuleVersions(w http.ResponseWriter, r *http.Request) {
	versions, err := s.deps.Rules.List(r.Context())
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": versions,
		"count": len(versions),
	})
}

func (s *Server) handleGetRuleVersion(w http.ResponseWriter, r *http.Request) {
	versionNumber, err := parseVersion(r)
	if err != nil {
		writeErrorResponse(w, r, "invalid_version", err)
		return
	}
	version, err := s.deps.Rules.Get(r.Context(), versionNumber)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, version)
}

func (s *Server) handlePublishRuleVersion(w http.ResponseWriter, r *http.Request) {
	s.transitionRuleVersion(w, r, true)
}

func (s *Server) handleArchiveRuleVersion(w http.ResponseWriter, r *http.Request) {
	s.transitionRuleVersion(w, r, false)
}

func (s *Server) transitionRuleVersion(
	w http.ResponseWriter,
	r *http.Request,
	publish bool,
) {
	versionNumber, err := parseVersion(r)
	if err != nil {
		writeErrorResponse(w, r, "invalid_version", err)
		return
	}
	var request transitionRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeErrorResponse(w, r, "invalid_json", err)
		return
	}
	if request.Actor == "" || request.Reason == "" {
		writeErrorResponse(
			w,
			r,
			"validation",
			errors.New("actor and reason are required"),
		)
		return
	}
	var version rule.Version
	if publish {
		version, err = s.deps.Rules.Publish(
			r.Context(),
			versionNumber,
			request.Actor,
			request.Reason,
			time.Now(),
		)
	} else {
		version, err = s.deps.Rules.Archive(
			r.Context(),
			versionNumber,
			request.Actor,
			request.Reason,
			time.Now(),
		)
	}
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, version)
}

func parseVersion(r *http.Request) (uint64, error) {
	raw := r.PathValue("version")
	value, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || value == 0 {
		return 0, errors.New("version must be a positive integer")
	}
	return value, nil
}

func writeErrorResponse(
	w http.ResponseWriter,
	r *http.Request,
	code string,
	err error,
) {
	writeJSON(w, http.StatusBadRequest, errorEnvelope{
		Error: errorBody{
			Code:      code,
			Message:   err.Error(),
			RequestID: requestIDFromContext(r.Context()),
		},
	})
}
