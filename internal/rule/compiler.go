package rule

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"
)

type Compiled struct {
	Definition          Definition
	SourcePrefixes      []netip.Prefix
	DestinationPrefixes []netip.Prefix
	Pattern             *regexp.Regexp
	Contains            []byte
}
type Plan struct {
	Version     uint64
	Digest      string
	Rules       []Compiled
	PublishedAt time.Time
}
type Compiler struct {
	MaxRules        int
	MaxPatternBytes int
	MaxCIDRs        int
}

func NewCompiler() *Compiler { return &Compiler{MaxRules: 1000, MaxPatternBytes: 512, MaxCIDRs: 64} }
func (c *Compiler) Validate(defs []Definition) []ValidationIssue {
	issues := []ValidationIssue{}
	if len(defs) > c.MaxRules {
		issues = append(issues, ValidationIssue{Field: "rules", Message: "rule count exceeds compiler limit"})
	}
	ids := map[string]struct{}{}
	for i, d := range defs {
		prefix := fmt.Sprintf("rules[%d]", i)
		if strings.TrimSpace(d.ID) == "" {
			issues = append(issues, ValidationIssue{Field: prefix + ".id", Message: "id is required"})
		} else if _, ok := ids[d.ID]; ok {
			issues = append(issues, ValidationIssue{RuleID: d.ID, Field: prefix + ".id", Message: "id must be unique"})
		} else {
			ids[d.ID] = struct{}{}
		}
		if d.Name == "" {
			issues = append(issues, ValidationIssue{RuleID: d.ID, Field: prefix + ".name", Message: "name is required"})
		}
		switch d.Protocol {
		case ProtocolAny, ProtocolTCP, ProtocolUDP, ProtocolICMP, ProtocolHTTP, ProtocolTLS, ProtocolDNS, ProtocolSSH:
		default:
			issues = append(issues, ValidationIssue{RuleID: d.ID, Field: prefix + ".protocol", Message: "unsupported protocol"})
		}
		switch d.Direction {
		case DirectionAny, DirectionAToB, DirectionBToA:
		default:
			issues = append(issues, ValidationIssue{RuleID: d.ID, Field: prefix + ".direction", Message: "unsupported direction"})
		}
		switch d.Action {
		case ActionAlert, ActionTag, ActionDropHint:
		default:
			issues = append(issues, ValidationIssue{RuleID: d.ID, Field: prefix + ".action", Message: "unsupported action"})
		}
		if d.Severity < 1 || d.Severity > 10 {
			issues = append(issues, ValidationIssue{RuleID: d.ID, Field: prefix + ".severity", Message: "severity must be between 1 and 10"})
		}
		if len(d.Regex) > c.MaxPatternBytes {
			issues = append(issues, ValidationIssue{RuleID: d.ID, Field: prefix + ".regex", Message: "pattern exceeds byte budget"})
		} else if d.Regex != "" {
			if _, err := regexp.Compile(d.Regex); err != nil {
				issues = append(issues, ValidationIssue{RuleID: d.ID, Field: prefix + ".regex", Message: err.Error()})
			}
		}
		if len(d.SourceCIDRs)+len(d.DestinationCIDRs) > c.MaxCIDRs {
			issues = append(issues, ValidationIssue{RuleID: d.ID, Field: prefix + ".cidrs", Message: "CIDR count exceeds limit"})
		}
		for _, cidr := range append(append([]string{}, d.SourceCIDRs...), d.DestinationCIDRs...) {
			if _, err := netip.ParsePrefix(cidr); err != nil {
				issues = append(issues, ValidationIssue{RuleID: d.ID, Field: prefix + ".cidrs", Message: fmt.Sprintf("invalid CIDR %q", cidr)})
			}
		}
		for _, pr := range append(append([]PortRange{}, d.SourcePorts...), d.DestinationPorts...) {
			if pr.From == 0 || pr.To == 0 || pr.From > pr.To {
				issues = append(issues, ValidationIssue{RuleID: d.ID, Field: prefix + ".ports", Message: "invalid port range"})
			}
		}
		if d.Threshold != nil && (d.Threshold.Count < 1 || d.Threshold.Window < time.Second) {
			issues = append(issues, ValidationIssue{RuleID: d.ID, Field: prefix + ".threshold", Message: "threshold count and window are invalid"})
		}
	}
	return issues
}
func (c *Compiler) Compile(version uint64, defs []Definition, at time.Time) (Plan, []ValidationIssue) {
	issues := c.Validate(defs)
	if len(issues) > 0 {
		return Plan{}, issues
	}
	rules := make([]Compiled, 0, len(defs))
	for _, d := range defs {
		if !d.Enabled {
			continue
		}
		item := Compiled{Definition: d, Contains: []byte(d.Contains)}
		for _, raw := range d.SourceCIDRs {
			p, _ := netip.ParsePrefix(raw)
			item.SourcePrefixes = append(item.SourcePrefixes, p.Masked())
		}
		for _, raw := range d.DestinationCIDRs {
			p, _ := netip.ParsePrefix(raw)
			item.DestinationPrefixes = append(item.DestinationPrefixes, p.Masked())
		}
		if d.Regex != "" {
			item.Pattern = regexp.MustCompile(d.Regex)
		}
		rules = append(rules, item)
	}
	sort.SliceStable(rules, func(i, j int) bool { return rules[i].Definition.Severity > rules[j].Definition.Severity })
	body, _ := json.Marshal(defs)
	sum := sha256.Sum256(body)
	return Plan{Version: version, Digest: hex.EncodeToString(sum[:]), Rules: rules, PublishedAt: at.UTC()}, nil
}
