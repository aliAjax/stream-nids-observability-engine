package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/enterprise-labs/stream-nids-engine/internal/evidence"
	"github.com/enterprise-labs/stream-nids-engine/internal/flow"
	"github.com/enterprise-labs/stream-nids-engine/internal/packet"
	"github.com/enterprise-labs/stream-nids-engine/internal/rule"
)

type errorEnvelope struct {
	Error errorBody `json:"error"`
}

type errorBody struct {
	Code      string            `json:"code"`
	Message   string            `json:"message"`
	RequestID string            `json:"request_id"`
	Fields    map[string]string `json:"fields,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		return
	}
}

func writeError(w http.ResponseWriter, r *http.Request, err error) {
	status, code := classifyError(err)
	writeJSON(w, status, errorEnvelope{
		Error: errorBody{
			Code:      code,
			Message:   err.Error(),
			RequestID: requestIDFromContext(r.Context()),
		},
	})
}

func classifyError(err error) (int, string) {
	switch {
	case errors.Is(err, errInvalidPacketInput):
		return http.StatusBadRequest, "invalid_packet_input"
	case errors.Is(err, rule.ErrVersionNotFound):
		return http.StatusNotFound, "rule_version_not_found"
	case errors.Is(err, rule.ErrNoPublishedVersion):
		return http.StatusConflict, "no_published_rules"
	case errors.Is(err, rule.ErrVersionConflict):
		return http.StatusConflict, "rule_version_conflict"
	case errors.Is(err, packet.ErrShortFrame):
		return http.StatusBadRequest, "short_frame"
	case errors.Is(err, packet.ErrMalformed):
		return http.StatusBadRequest, "malformed_packet"
	case errors.Is(err, packet.ErrUnsupported):
		return http.StatusUnprocessableEntity, "unsupported_packet"
	case errors.Is(err, flow.ErrCapacity):
		return http.StatusServiceUnavailable, "flow_capacity"
	case errors.Is(err, evidence.ErrEvidenceLimit):
		return http.StatusInsufficientStorage, "evidence_capacity"
	default:
		return http.StatusInternalServerError, "internal_error"
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return fmt.Errorf("decode JSON request: %w", err)
	}
	if decoder.More() {
		return errors.New("request contains more than one JSON value")
	}
	return nil
}
