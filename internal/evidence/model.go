package evidence

import "time"

type Finding struct {
	ID           string            `json:"id"`
	RuleID       string            `json:"rule_id"`
	RuleVersion  uint64            `json:"rule_version"`
	Severity     int               `json:"severity"`
	Action       string            `json:"action"`
	FlowKey      string            `json:"flow_key"`
	PacketDigest string            `json:"packet_digest"`
	Timestamp    time.Time         `json:"timestamp"`
	Protocol     string            `json:"protocol"`
	Source       string            `json:"source"`
	Destination  string            `json:"destination"`
	PayloadHex   string            `json:"payload_hex,omitempty"`
	MatchedField string            `json:"matched_field,omitempty"`
	Explanation  string            `json:"explanation"`
	Tags         map[string]string `json:"tags,omitempty"`
}
type Query struct {
	FlowKey string
	RuleID  string
	Since   time.Time
	Limit   int
}
