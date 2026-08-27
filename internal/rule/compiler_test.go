package rule

import (
	"testing"
	"time"
)

func TestCompilerRejectsInvalidRule(t *testing.T) {
	compiler := NewCompiler()
	issues := compiler.Validate([]Definition{{
		ID:        "bad",
		Name:      "bad",
		Protocol:  Protocol("bogus"),
		Direction: DirectionAny,
		Action:    ActionAlert,
		Severity:  20,
		Regex:     "(",
		Enabled:   true,
	}})
	if len(issues) < 3 {
		t.Fatalf("expected multiple issues, got %#v", issues)
	}
}

func TestCompilerProducesStableDigest(t *testing.T) {
	compiler := NewCompiler()
	definitions := []Definition{{
		ID:        "one",
		Name:      "one",
		Protocol:  ProtocolHTTP,
		Direction: DirectionAny,
		Action:    ActionAlert,
		Severity:  5,
		Enabled:   true,
	}}
	one, issues := compiler.Compile(1, definitions, time.Unix(1, 0))
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	two, issues := compiler.Compile(1, definitions, time.Unix(2, 0))
	if len(issues) != 0 {
		t.Fatal(issues)
	}
	if one.Digest != two.Digest {
		t.Fatalf("digest changed: %s != %s", one.Digest, two.Digest)
	}
}
