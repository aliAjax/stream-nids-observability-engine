package detection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/enterprise-labs/stream-nids-engine/internal/evidence"
	"github.com/enterprise-labs/stream-nids-engine/internal/flow"
	"github.com/enterprise-labs/stream-nids-engine/internal/packet"
	"github.com/enterprise-labs/stream-nids-engine/internal/rule"
	"net/netip"
	"strings"
	"time"
)

type Engine struct {
	table      *flow.Table
	fragments  *packet.FragmentAssembler
	rules      rule.Repository
	compiler   *rule.Compiler
	evidence   evidence.Repository
	next       uint64
	thresholds *thresholdTracker
}

func NewEngine(table *flow.Table, fragments *packet.FragmentAssembler, rules rule.Repository, ev evidence.Repository) *Engine {
	return &Engine{
		table:      table,
		fragments:  fragments,
		rules:      rules,
		compiler:   rule.NewCompiler(),
		evidence:   ev,
		thresholds: newThresholdTracker(),
	}
}

type Result struct {
	Packet      packet.Packet      `json:"packet"`
	Flow        flow.Record        `json:"flow"`
	Stream      []byte             `json:"-"`
	Application Application        `json:"application"`
	Findings    []evidence.Finding `json:"findings"`
}

func (e *Engine) Observe(ctx context.Context, p packet.Packet) (Result, error) {
	if p.Payload == nil {
		p.Payload = []byte{}
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	assembled, complete, err := e.fragments.Add(p)
	if err != nil {
		return Result{}, fmt.Errorf("reassemble fragments: %w", err)
	}
	if !complete {
		return Result{Packet: p, Findings: []evidence.Finding{}}, nil
	}
	p.Payload = assembled
	record, stream, err := e.table.Observe(p)
	if err != nil {
		return Result{}, fmt.Errorf("observe flow: %w", err)
	}
	app := Application{Protocol: "unknown"}
	var sp, dp uint16
	if p.TCP != nil {
		sp = p.TCP.SourcePort
		dp = p.TCP.DestinationPort
	} else if p.UDP != nil {
		sp = p.UDP.SourcePort
		dp = p.UDP.DestinationPort
	}
	app = Identify(stream, sp, dp)
	v, err := e.rules.Published(ctx)
	if err != nil {
		return Result{Packet: p, Flow: record, Stream: stream, Application: app, Findings: []evidence.Finding{}}, nil
	}
	plan, issues := e.compiler.Compile(v.Number, v.Rules, *v.PublishedAt)
	if len(issues) > 0 {
		return Result{}, fmt.Errorf("compile published rules: %v", issues)
	}
	findings := []evidence.Finding{}
	for _, compiled := range plan.Rules {
		if ok, field := match(compiled, p, record, app, stream); ok {
			if compiled.Definition.Threshold != nil && !e.thresholds.Observe(
				compiled.Definition.ID,
				record.Key.String(),
				p.Timestamp,
				compiled.Definition.Threshold.Count,
				compiled.Definition.Threshold.Window,
			) {
				continue
			}
			f := evidence.Finding{ID: findingID(compiled.Definition.ID, p.Digest), RuleID: compiled.Definition.ID, RuleVersion: plan.Version, Severity: compiled.Definition.Severity, Action: string(compiled.Definition.Action), FlowKey: record.Key.String(), PacketDigest: p.Digest, Timestamp: p.Timestamp, Protocol: app.Protocol, Source: p.IP.Source.String(), Destination: p.IP.Destination.String(), PayloadHex: p.PayloadHex(96), MatchedField: field, Explanation: fmt.Sprintf("rule %s matched %s", compiled.Definition.ID, field), Tags: compiled.Definition.Tags}
			if err := e.evidence.Put(ctx, f); err != nil {
				return Result{}, fmt.Errorf("store finding: %w", err)
			}
			findings = append(findings, f)
		}
	}
	return Result{Packet: p, Flow: record, Stream: stream, Application: app, Findings: findings}, nil
}
func match(c rule.Compiled, p packet.Packet, record flow.Record, app Application, stream []byte) (bool, string) {
	d := c.Definition
	_, packetDirection, _ := flow.FromPacket(p)
	if d.Direction == rule.DirectionAToB && packetDirection != flow.AToB {
		return false, "direction"
	}
	if d.Direction == rule.DirectionBToA && packetDirection != flow.BToA {
		return false, "direction"
	}
	if d.Protocol != rule.ProtocolAny && string(d.Protocol) != app.Protocol && string(d.Protocol) != protocolName(p.IP.Protocol) {
		return false, "protocol"
	}
	if len(c.SourcePrefixes) > 0 && !prefixContains(c.SourcePrefixes, p.IP.Source) {
		return false, "source_cidr"
	}
	if len(c.DestinationPrefixes) > 0 && !prefixContains(c.DestinationPrefixes, p.IP.Destination) {
		return false, "destination_cidr"
	}
	var src, dst uint16
	if p.TCP != nil {
		src = p.TCP.SourcePort
		dst = p.TCP.DestinationPort
	}
	if p.UDP != nil {
		src = p.UDP.SourcePort
		dst = p.UDP.DestinationPort
	}
	if !portsMatch(d.SourcePorts, src) || !portsMatch(d.DestinationPorts, dst) {
		return false, "port"
	}
	if len(c.Contains) > 0 && !containsFold(stream, c.Contains) {
		return false, "contains"
	}
	if c.Pattern != nil && !c.Pattern.Match(stream) {
		return false, "regex"
	}
	switch {
	case d.HTTPMethod != "":
		if app.HTTP == nil || !strings.EqualFold(app.HTTP.Method, d.HTTPMethod) {
			return false, "http_method"
		}
	case d.HTTPPathPrefix != "":
		if app.HTTP == nil || !strings.HasPrefix(app.HTTP.Path, d.HTTPPathPrefix) {
			return false, "http_path"
		}
	case d.TLSHostname != "":
		if app.TLS == nil || !strings.EqualFold(app.TLS.ServerName, d.TLSHostname) {
			return false, "tls_hostname"
		}
	case d.DNSQNameSuffix != "":
		if app.DNS == nil || !strings.HasSuffix(strings.ToLower(app.DNS.QName), strings.ToLower(d.DNSQNameSuffix)) {
			return false, "dns_qname"
		}
	}
	_ = record
	return true, "packet"
}
func prefixContains(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
func portsMatch(ranges []rule.PortRange, v uint16) bool {
	if len(ranges) == 0 {
		return true
	}
	for _, r := range ranges {
		if v >= r.From && v <= r.To {
			return true
		}
	}
	return false
}
func containsFold(data, needle []byte) bool {
	return strings.Contains(strings.ToLower(string(data)), strings.ToLower(string(needle)))
}
func protocolName(p packet.IPProtocol) string {
	switch p {
	case packet.ProtocolTCP:
		return "tcp"
	case packet.ProtocolUDP:
		return "udp"
	case packet.ProtocolICMP, packet.ProtocolIPv6ICMP:
		return "icmp"
	}
	return "unknown"
}
func findingID(ruleID, digest string) string {
	sum := sha256.Sum256([]byte(ruleID + ":" + digest))
	return "fd_" + hex.EncodeToString(sum[:12])
}
func _time(t time.Time) time.Time { return t }
