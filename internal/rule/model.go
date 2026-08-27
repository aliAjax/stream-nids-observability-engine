package rule

import "time"

type Status string

const (
	StatusDraft     Status = "draft"
	StatusPublished Status = "published"
	StatusArchived  Status = "archived"
)

type Direction string

const (
	DirectionAny  Direction = "any"
	DirectionAToB Direction = "a_to_b"
	DirectionBToA Direction = "b_to_a"
)

type Action string

const (
	ActionAlert    Action = "alert"
	ActionTag      Action = "tag"
	ActionDropHint Action = "drop_hint"
)

type Protocol string

const (
	ProtocolAny  Protocol = "any"
	ProtocolTCP  Protocol = "tcp"
	ProtocolUDP  Protocol = "udp"
	ProtocolICMP Protocol = "icmp"
	ProtocolHTTP Protocol = "http"
	ProtocolTLS  Protocol = "tls"
	ProtocolDNS  Protocol = "dns"
	ProtocolSSH  Protocol = "ssh"
)

type PortRange struct {
	From uint16 `json:"from"`
	To   uint16 `json:"to"`
}
type Threshold struct {
	Count  int           `json:"count"`
	Window time.Duration `json:"window"`
}
type Definition struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	Description      string            `json:"description,omitempty"`
	Protocol         Protocol          `json:"protocol"`
	Direction        Direction         `json:"direction"`
	SourceCIDRs      []string          `json:"source_cidrs,omitempty"`
	DestinationCIDRs []string          `json:"destination_cidrs,omitempty"`
	SourcePorts      []PortRange       `json:"source_ports,omitempty"`
	DestinationPorts []PortRange       `json:"destination_ports,omitempty"`
	Contains         string            `json:"contains,omitempty"`
	Regex            string            `json:"regex,omitempty"`
	HTTPMethod       string            `json:"http_method,omitempty"`
	HTTPPathPrefix   string            `json:"http_path_prefix,omitempty"`
	TLSHostname      string            `json:"tls_hostname,omitempty"`
	DNSQNameSuffix   string            `json:"dns_qname_suffix,omitempty"`
	Threshold        *Threshold        `json:"threshold,omitempty"`
	Action           Action            `json:"action"`
	Severity         int               `json:"severity"`
	Tags             map[string]string `json:"tags,omitempty"`
	Enabled          bool              `json:"enabled"`
}
type Version struct {
	Number      uint64       `json:"number"`
	Status      Status       `json:"status"`
	Rules       []Definition `json:"rules"`
	CreatedAt   time.Time    `json:"created_at"`
	PublishedAt *time.Time   `json:"published_at,omitempty"`
	Actor       string       `json:"actor"`
	Reason      string       `json:"reason"`
	Digest      string       `json:"digest"`
}
type ValidationIssue struct {
	RuleID  string `json:"rule_id"`
	Field   string `json:"field"`
	Message string `json:"message"`
}
