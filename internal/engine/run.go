package engine

import (
	"cmp"
	"context"
	"errors"
	"os"
	"slices"
	"sync"

	"github.com/scholarly360/SkillVigil/internal/advisory"
	"github.com/scholarly360/SkillVigil/internal/artifact"
	"github.com/scholarly360/SkillVigil/internal/checks"
	"github.com/scholarly360/SkillVigil/internal/discovery"
)

const Version = "0.3.0"
const MaxWorkers = 16

type Options struct {
	Path, FailOn string
	SkipCVE      bool
	Workers      int
	Matcher      checks.Matcher
	Database     advisory.Metadata
}

type Counts struct {
	Entries      int   `json:"entries"`
	Files        int   `json:"files"`
	Bytes        int64 `json:"bytes"`
	Binary       int   `json:"binary"`
	Links        int   `json:"links"`
	Special      int   `json:"special"`
	Dependencies int   `json:"dependencies"`
	Packages     int   `json:"packages_checked"`
	Findings     int   `json:"findings"`
}

type Coverage struct {
	Status     string                        `json:"status"`
	Checked    int                           `json:"checked"`
	Ecosystems map[string]*EcosystemCoverage `json:"ecosystems,omitempty"`
}

type EcosystemCoverage struct {
	Status   string `json:"status"`
	Files    int    `json:"files"`
	Checked  int    `json:"files_checked"`
	Packages int    `json:"packages_checked"`
}

type Report struct {
	SchemaVersion int                  `json:"schema_version"`
	Version       string               `json:"version"`
	Status        string               `json:"status"`
	Decision      string               `json:"policy_decision"`
	Threshold     string               `json:"fail_on"`
	Coverage      map[string]*Coverage `json:"coverage"`
	Skills        []string             `json:"skills"`
	Counts        Counts               `json:"counts"`
	Exclusions    []discovery.Issue    `json:"exclusions"`
	Errors        []discovery.Issue    `json:"errors"`
	Database      advisory.Metadata    `json:"database"`
	Findings      []checks.Finding     `json:"findings"`
}

func (r Report) ExitCode() int {
	if r.Status == "incomplete" {
		return 3
	}
	if r.Decision == "BLOCK" {
		return 1
	}
	return 0
}

func rank(s string) int { return slices.Index([]string{"low", "medium", "high", "critical"}, s) }

func (o Options) Validate() error {
	if rank(o.FailOn) < 0 || o.Workers < 1 || o.Workers > MaxWorkers {
		return errors.New("invalid severity or worker count")
	}
	return nil
}

func Run(ctx context.Context, o Options) (Report, error) {
	if err := o.Validate(); err != nil {
		return Report{}, err
	}
	root, err := discovery.Open(o.Path)
	if err != nil {
		return Report{}, err
	}
	defer root.Close()
	inv := discovery.Walk(ctx, root, discovery.Defaults())
	report := collector{gap: len(inv.Errors) > 0, Report: Report{SchemaVersion: 1, Version: Version, Status: "complete", Decision: "PASS", Threshold: o.FailOn,
		Skills: inv.Skills, Exclusions: inv.Exclusions, Errors: inv.Errors, Findings: []checks.Finding{},
		Counts:   Counts{Entries: inv.Entries, Links: inv.Links, Special: inv.Special},
		Coverage: map[string]*Coverage{}, Database: o.Database}}
	if report.Database.Status == "" {
		report.Database.Status = "unavailable"
	}
	var scanners []checks.Scanner
	for _, rule := range checks.Registry() {
		scanners = append(scanners, rule)
		report.Coverage[rule.ID()] = &Coverage{Status: "not_applicable"}
	}
	report.Coverage["cve"] = &Coverage{Status: "not_applicable", Ecosystems: map[string]*EcosystemCoverage{}}
	if !o.SkipCVE {
		scanners = append(scanners, checks.Dependencies{Matcher: o.Matcher})
	}
	// Process bounded batches. Each worker owns one slot and the collector
	// consumes slots in inventory order, even at the global finding limit.
	for batch := range slices.Chunk(inv.Files, o.Workers) {
		if ctx.Err() != nil {
			break
		}
		out := make([]outcome, len(batch))
		var wg sync.WaitGroup
		for i, f := range batch {
			wg.Go(func() { out[i] = inspect(ctx, root, f, scanners) })
		}
		wg.Wait()
		for i, res := range out {
			report.add(batch[i].Path, res)
		}
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	report.finish(o.SkipCVE)
	return report.Report, nil
}

type collector struct {
	Report
	gap, truncated bool
}

func (report *collector) add(p string, res outcome) {
	if res.hardLink {
		report.Counts.Links++
		report.Exclusions = append(report.Exclusions, discovery.Issue{Path: p, Reason: "multiple hard links"})
		return
	}
	if eco := artifact.Ecosystem(p); eco != "" {
		report.Counts.Dependencies++
		coverage := report.Coverage["cve"].Ecosystems
		if coverage[eco] == nil {
			coverage[eco] = &EcosystemCoverage{Status: "complete"}
		}
		c := coverage[eco]
		c.Files++
		c.Packages += res.packages
		if slices.Contains(res.checked, "cve") {
			c.Checked++
		} else {
			c.Status = "incomplete"
		}
	}
	if !res.read {
		report.gap = true
	} else {
		report.Counts.Files++
		report.Counts.Bytes += int64(res.size)
	}
	if res.binary {
		report.Counts.Binary++
		report.Exclusions = append(report.Exclusions, discovery.Issue{Path: p, Reason: "binary or non-UTF-8 content"})
	}
	report.Errors = append(report.Errors, res.errors...)
	report.Counts.Packages += res.packages
	for _, id := range res.checked {
		report.Coverage[id].Checked++
	}
	for _, id := range res.failed {
		report.Coverage[id].Status = "incomplete"
	}
	const maxFindings = 50000
	if !report.truncated && len(res.findings) > maxFindings-len(report.Findings) {
		report.Errors = append(report.Errors, discovery.Issue{Path: p, Reason: "report finding limit exceeded"})
		report.truncated = true
		report.gap = true
	}
	for _, f := range res.findings {
		if rank(f.Severity) >= rank(report.Threshold) {
			report.Decision = "BLOCK"
		}
		if len(report.Findings) < maxFindings {
			report.Findings = append(report.Findings, f)
		}
	}
}

func (report *collector) finish(skipCVE bool) {
	for _, c := range report.Coverage {
		if report.gap {
			c.Status = "incomplete"
		} else if c.Status != "incomplete" && c.Checked > 0 {
			c.Status = "complete"
		}
	}
	if skipCVE {
		report.Coverage["cve"].Status = "skipped"
		for _, c := range report.Coverage["cve"].Ecosystems {
			c.Status = "skipped"
		}
	}
	if len(report.Errors) > 0 {
		report.Status = "incomplete"
	}
	slices.SortFunc(report.Findings, compare)
	report.Findings = slices.CompactFunc(report.Findings, func(a, b checks.Finding) bool { return compare(a, b) == 0 })
	report.Counts.Findings = len(report.Findings)
}

func compare(a, b checks.Finding) int {
	id := func(f checks.Finding) string {
		if f.Match != nil {
			return f.Match.ID
		}
		return ""
	}
	return cmp.Or(cmp.Compare(a.Skill, b.Skill), cmp.Compare(a.Path, b.Path), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column), cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(id(a), id(b)))
}

type outcome struct {
	read, binary, hardLink bool
	size                   int
	packages               int
	errors                 []discovery.Issue
	checked, failed        []string
	findings               []checks.Finding
}

func inspect(ctx context.Context, root *os.Root, f discovery.File, scanners []checks.Scanner) outcome {
	var out outcome
	data, err := f.Read(root)
	if errors.Is(err, discovery.ErrHardLink) {
		out.hardLink = true
		return out
	}
	if err != nil {
		out.errors = append(out.errors, discovery.Issue{Path: f.Path, Reason: "cannot read file or file changed"})
		return out
	}
	out.read = true
	out.size = len(data)
	a, err := artifact.Parse(f.Path, f.Skill, data)
	out.binary = a.Binary
	if err != nil {
		out.errors = append(out.errors, discovery.Issue{Path: f.Path, Reason: err.Error()})
		out.failed = append(out.failed, "SV-PERM-001")
		if a.Binary {
			for _, s := range scanners {
				if s.ID() != "cve" {
					out.failed = append(out.failed, s.ID())
				}
			}
		}
	}
	for _, s := range scanners {
		if !s.Supports(a) || ctx.Err() != nil {
			continue
		}
		result, err := s.Scan(ctx, a)
		out.packages += result.PackagesChecked
		out.findings = append(out.findings, result.Findings...)
		if err != nil {
			out.failed = append(out.failed, s.ID())
			out.errors = append(out.errors, discovery.Issue{Path: f.Path, Reason: s.ID() + " incomplete: " + err.Error()})
		} else {
			out.checked = append(out.checked, s.ID())
		}
	}
	return out
}
