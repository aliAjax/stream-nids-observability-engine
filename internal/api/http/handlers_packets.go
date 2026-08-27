package httpapi

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/enterprise-labs/stream-nids-engine/internal/detection"
)

var errInvalidPacketInput = errors.New("invalid packet input")

type packetRequest struct {
	Data       string    `json:"data"`
	Encoding   string    `json:"encoding"`
	Timestamp  time.Time `json:"timestamp,omitempty"`
	WireLength int       `json:"wire_length,omitempty"`
}

type batchPacketRequest struct {
	Packets []packetRequest `json:"packets"`
}

type batchItem struct {
	Index  int               `json:"index"`
	Result *detection.Result `json:"result,omitempty"`
	Error  string            `json:"error,omitempty"`
}

func (s *Server) handleIngestPacket(w http.ResponseWriter, r *http.Request) {
	var request packetRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeErrorResponse(w, r, "invalid_json", err)
		return
	}
	result, err := s.ingest(r, request)
	if err != nil {
		writeError(w, r, err)
		return
	}
	writeJSON(w, http.StatusAccepted, result)
}

func (s *Server) handleIngestBatch(w http.ResponseWriter, r *http.Request) {
	var request batchPacketRequest
	if err := decodeJSON(w, r, &request); err != nil {
		writeErrorResponse(w, r, "invalid_json", err)
		return
	}
	if len(request.Packets) == 0 || len(request.Packets) > 100 {
		writeErrorResponse(
			w,
			r,
			"validation",
			errors.New("packets must contain between 1 and 100 items"),
		)
		return
	}
	items := make([]batchItem, 0, len(request.Packets))
	accepted := 0
	for index, item := range request.Packets {
		if err := r.Context().Err(); err != nil {
			writeError(w, r, err)
			return
		}
		result, err := s.ingest(r, item)
		if err != nil {
			items = append(items, batchItem{Index: index, Error: err.Error()})
			continue
		}
		accepted++
		copy := result
		items = append(items, batchItem{Index: index, Result: &copy})
	}
	writeJSON(w, http.StatusMultiStatus, map[string]any{
		"accepted": accepted,
		"rejected": len(items) - accepted,
		"items":    items,
	})
}

func (s *Server) ingest(
	r *http.Request,
	request packetRequest,
) (detection.Result, error) {
	if request.Encoding != "" && request.Encoding != "base64" {
		return detection.Result{}, fmt.Errorf(
			"%w: encoding must be base64",
			errInvalidPacketInput,
		)
	}
	raw, err := base64.StdEncoding.DecodeString(request.Data)
	if err != nil {
		return detection.Result{}, fmt.Errorf(
			"%w: data is not valid base64",
			errInvalidPacketInput,
		)
	}
	at := request.Timestamp
	if at.IsZero() {
		at = time.Now()
	}
	packetValue, err := s.deps.Decoder.Decode(raw, at, request.WireLength)
	if err != nil {
		s.deps.Metrics.Counter("nids_packets_rejected_total").Add(1)
		return detection.Result{}, err
	}
	result, err := s.deps.Engine.Observe(r.Context(), packetValue)
	if err != nil {
		s.deps.Metrics.Counter("nids_packets_rejected_total").Add(1)
		return detection.Result{}, err
	}
	s.deps.Metrics.Counter("nids_packets_total").Add(1)
	s.deps.Metrics.Counter("nids_findings_total").Add(uint64(len(result.Findings)))
	active, _ := s.deps.Flows.Stats()
	s.deps.Metrics.Gauge("nids_active_flows").Store(int64(active))
	return result, nil
}
