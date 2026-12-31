package checks

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/scholarly360/SkillVigil/internal/advisory"
	"github.com/scholarly360/SkillVigil/internal/artifact"
)

type testIndex struct{}

func (testIndex) Lookup(_ context.Context, p advisory.Package) ([]advisory.Match, error) {
	if p.Name == "unresolved" {
		return nil, errors.New("unsupported advisory range or version")
	}
	return []advisory.Match{{ID: "SYN-1", Severity: "medium"}, {ID: "SYN-2", Severity: "unknown"}}, nil
}

func TestDependencies(t *testing.T) {
	a := artifact.Artifact{Path: "a/requirements.txt", Text: "unresolved==1\nsample==2\n-r private.txt\nsample==3", Skill: "a"}
	d := Dependencies{}
	if !d.Supports(a) || d.ID() != "cve" {
		t.Fatal(d)
	}
	if _, err := d.Scan(t.Context(), a); err == nil {
		t.Fatal("missing index")
	}
	d.Matcher = testIndex{}
	res, err := d.Scan(t.Context(), a)
	if err == nil || !strings.Contains(err.Error(), "unsupported advisory") || strings.Contains(err.Error(), "private.txt") || len(res.Findings) != 4 || res.PackagesChecked != 2 {
		t.Fatal(res, err)
	}
	f := res.Findings[0]
	if f.ID != "SYN-1" || f.Package.Version != "2" || f.Line != 2 || f.Skill != "a" || f.RuleID != "SV-CVE-001" {
		t.Fatal(f)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err = d.Scan(ctx, a); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	a.Text = strings.Repeat("sample==1\n", 501)
	if res, err = d.Scan(t.Context(), a); len(res.Findings) != 1000 || err == nil {
		t.Fatal(len(res.Findings), err)
	}
	a.Text = "sample==1"
	if res, err = d.Scan(t.Context(), a); len(res.Findings) != 2 || err != nil {
		t.Fatal(res, err)
	}
}
