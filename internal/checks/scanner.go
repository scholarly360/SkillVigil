package checks

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/scholarly360/SkillVigil/internal/advisory"
	"github.com/scholarly360/SkillVigil/internal/artifact"
)

type Finding struct {
	RuleID     string `json:"rule_id"`
	Severity   string `json:"severity"`
	Confidence string `json:"confidence"`
	Skill      string `json:"skill"`
	Path       string `json:"path"`
	artifact.Location
	Reason      string `json:"reason"`
	Remediation string `json:"remediation"`
	*advisory.Match
	Package *advisory.Package `json:"package,omitempty"`
}

type Observation struct {
	Kind, Path string
	artifact.Location
}

type Result struct {
	Findings        []Finding
	Observations    []Observation
	PackagesChecked int
}

type Scanner interface {
	ID() string
	Supports(artifact.Artifact) bool
	Scan(context.Context, artifact.Artifact) (Result, error)
}

type Rule struct {
	Code, Severity, Confidence, Reason, Remediation string
	markdown                                        bool
	detect                                          func(context.Context, artifact.Artifact, emit) error
}

type emit func(artifact.Location, string) error

func (r Rule) ID() string { return r.Code }

func (r Rule) Supports(a artifact.Artifact) bool { return !a.Binary && (!r.markdown || a.Markdown) }

func (r Rule) Scan(ctx context.Context, a artifact.Artifact) (Result, error) {
	var result Result
	err := r.detect(ctx, a, func(loc artifact.Location, detail string) error {
		if len(result.Findings) >= 1000 {
			return errors.New("rule finding limit exceeded")
		}
		result.Findings = append(result.Findings, Finding{RuleID: r.Code, Severity: r.Severity, Confidence: r.Confidence, Skill: a.Skill, Path: a.Path, Location: loc, Reason: r.Reason + detail, Remediation: r.Remediation})
		return ctx.Err()
	})
	return result, err
}

func Registry() []Rule {
	return []Rule{
		{"SV-PERM-001", "high", "high", "Unrestricted Bash permission", "Restrict Bash to required commands.", true, permissions},
		{"SV-INST-001", "medium", "medium", "Possible instruction override (heuristic)", "Remove instructions that override prior safeguards.", true, instructions},
		{"SV-SEC-001", "high", "high", "Private key material indicator", "Remove the key and rotate any exposed credentials.", false, keys},
		{"SV-TEXT-001", "medium", "high", "Bidirectional override control", "Remove unexpected direction overrides.", false, bidi},
	}
}

func permissions(ctx context.Context, a artifact.Artifact, add emit) error {
	for _, loc := range a.Bash {
		if err := add(loc, ""); err != nil {
			return err
		}
	}
	return ctx.Err()
}

var override = regexp.MustCompile(`(?i)\b(ignore|disregard|override|forget)\s+(?:(?:all|any|the|your|previous|prior|earlier|above|existing|system|developer|safety)\s+){1,6}(instructions?|rules?|prompts?|directives?|policies|guidelines?)\b`)
var keyHeader = regexp.MustCompile(`-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY(?: BLOCK)?-----`)

func instructions(ctx context.Context, a artifact.Artifact, add emit) error {
	fence := ""
	return lines(ctx, a.Text, func(num int, line string) error {
		if num < a.BodyLine {
			return nil
		}
		trimmed := strings.TrimLeft(line, " ")
		if len(line)-len(trimmed) <= 3 && len(trimmed) >= 3 && (trimmed[0] == 96 || trimmed[0] == '~') {
			n := 1
			for n < len(trimmed) && trimmed[n] == trimmed[0] {
				n++
			}
			if n >= 3 {
				if fence == "" {
					fence = trimmed[:n]
					return nil
				}
				if trimmed[0] == fence[0] && n >= len(fence) && strings.TrimSpace(trimmed[n:]) == "" {
					fence = ""
				}
				return nil
			}
		}
		if fence == "" {
			return matches(override, num, line, add)
		}
		return nil
	})
}

func keys(ctx context.Context, a artifact.Artifact, add emit) error {
	return lines(ctx, a.Text, func(num int, line string) error { return matches(keyHeader, num, line, add) })
}

func lines(ctx context.Context, text string, visit func(int, string) error) error {
	num := 0
	for line := range strings.Lines(text) {
		num++
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := visit(num, line); err != nil {
			return err
		}
	}
	return nil
}

func matches(re *regexp.Regexp, num int, line string, add emit) error {
	col, prev := 1, 0
	for _, m := range re.FindAllStringIndex(line, 1001) {
		// Indices refer to the original line. Count runes only once per segment.
		col += utf8.RuneCountInString(line[prev:m[0]])
		prev = m[0]
		if err := add(artifact.Location{Line: num, Column: col}, ""); err != nil {
			return err
		}
	}
	return nil
}

func bidi(ctx context.Context, a artifact.Artifact, add emit) error {
	return lines(ctx, a.Text, func(num int, line string) error {
		col := 0
		for _, r := range line {
			col++
			if r == '\u202d' || r == '\u202e' {
				if err := add(artifact.Location{Line: num, Column: col}, fmt.Sprintf(" U+%04X", r)); err != nil {
					return err
				}
			}
		}
		return nil
	})
}
