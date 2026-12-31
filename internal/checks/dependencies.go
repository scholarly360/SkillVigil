package checks

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/scholarly360/SkillVigil/internal/advisory"
	"github.com/scholarly360/SkillVigil/internal/artifact"
	"github.com/scholarly360/SkillVigil/internal/dependency"
)

type Matcher interface {
	Lookup(context.Context, advisory.Package) ([]advisory.Match, error)
}

type Dependencies struct{ Matcher Matcher }

func (Dependencies) ID() string                        { return "cve" }
func (Dependencies) Supports(a artifact.Artifact) bool { return artifact.Dependency(a.Path) }

func (d Dependencies) Scan(ctx context.Context, a artifact.Artifact) (Result, error) {
	var result Result
	if d.Matcher == nil {
		return result, errors.New("local advisory database unavailable")
	}
	inv := dependency.Parse(a)
	var gaps []string
	if inv.Gap != "" {
		gaps = append(gaps, inv.Gap)
	}
	for _, pin := range inv.Pins {
		if ctx.Err() != nil {
			return result, ctx.Err()
		}
		matches, err := d.Matcher.Lookup(ctx, pin.Package)
		if err != nil {
			if !slices.Contains(gaps, err.Error()) {
				gaps = append(gaps, err.Error())
			}
		} else {
			result.PackagesChecked++
		}
		for _, m := range matches {
			if len(result.Findings) >= 1000 {
				return result, errors.New("advisory finding limit exceeded")
			}
			result.Findings = append(result.Findings, Finding{
				RuleID: "SV-CVE-001", Severity: m.Severity, Confidence: "high", Skill: a.Skill, Path: a.Path, Location: pin.Location,
				Reason:      "Package version matches an advisory. Runtime reachability was not evaluated.",
				Remediation: "Review the advisory and update to an unaffected version.",
				Match:       &m, Package: &pin.Package,
			})
		}
	}
	if len(gaps) > 0 {
		return result, errors.New(strings.Join(gaps, ", "))
	}
	return result, nil
}
