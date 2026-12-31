// Package advisory owns the local OSV index and ecosystem-aware matching.
package advisory

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"deps.dev/util/semver"
	cvss2 "github.com/pandatix/go-cvss/20"
	cvss30 "github.com/pandatix/go-cvss/30"
	cvss31 "github.com/pandatix/go-cvss/31"
	cvss4 "github.com/pandatix/go-cvss/40"
)

func system(eco string) semver.System {
	switch eco {
	case "npm":
		return semver.NPM
	case "PyPI":
		return semver.PyPI
	case "Go":
		return semver.Go
	case "crates.io":
		return semver.Cargo
	case "Maven":
		return semver.Maven
	case "NuGet":
		return semver.NuGet
	case "RubyGems":
		return semver.RubyGems
	case "Packagist":
		return semver.Composer
	}
	return semver.DefaultSystem
}

var separators = regexp.MustCompile(`[-_.]+`)
var schemaVersion = regexp.MustCompile(`^1\.[0-9]+\.[0-9]+$`)
var npmName = regexp.MustCompile(`^(@[a-zA-Z0-9_~.-]+/)?[a-zA-Z0-9_~.-]+$`)
var pypiName = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9._-]*[a-zA-Z0-9])?$`)
var packageName = regexp.MustCompile(`^[@a-zA-Z0-9_][a-zA-Z0-9_.+:/~-]*$`)
var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,159}$`)
var triplet = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+($|[-+])`)
var versionText = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.!+-]*$`)

func Normalize(eco, name string) string {
	if len(name) > 512 || !packageName.MatchString(name) {
		return ""
	}
	switch eco {
	case "PyPI":
		if !pypiName.MatchString(name) {
			return ""
		}
		return separators.ReplaceAllString(strings.ToLower(name), "-")
	case "npm":
		if !npmName.MatchString(name) {
			return ""
		}
		return strings.ToLower(name)
	case "NuGet", "Packagist":
		return strings.ToLower(name)
	}
	return name
}

func parseVersion(eco, v string) *semver.Version {
	if len(v) > 256 || !versionText.MatchString(v) || system(eco) == semver.DefaultSystem {
		return nil
	}
	if eco == "npm" || eco == "crates.io" || eco == "Go" {
		if !triplet.MatchString(v) {
			return nil
		}
		if eco == "Go" && !strings.HasPrefix(v, "v") {
			v = "v" + v
		}
	}
	parsed, err := system(eco).Parse(v)
	if err != nil || parsed.IsWildcard() {
		return nil
	}
	return parsed
}

type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Kind      string `json:"version_kind"`
}

type score struct{ Type, Score string }

type specific struct{ Severity string }

type affected struct {
	Package  Package     `json:"package"`
	Versions []string    `json:"versions"`
	Ranges   []intervals `json:"ranges"`
	Severity []score     `json:"severity"`
	Specific specific    `json:"database_specific"`
}

type intervals struct {
	Type   string              `json:"type"`
	Events []map[string]string `json:"events"`
}

type record struct {
	Schema    string     `json:"schema_version,omitempty"`
	ID        string     `json:"id"`
	Modified  time.Time  `json:"modified"`
	Withdrawn *time.Time `json:"withdrawn,omitempty"`
	Aliases   []string   `json:"aliases"`
	Severity  []score    `json:"severity"`
	Specific  specific   `json:"database_specific"`
	Affected  []affected `json:"affected"`
}

var invalid = errors.New("invalid SkillVigil database or OSV data")

func decode(data []byte) (record, error) {
	var r record
	if json.Unmarshal(data, &r) != nil || !identifier.MatchString(r.ID) || r.Modified.IsZero() || r.Schema != "" && !schemaVersion.MatchString(r.Schema) {
		return r, invalid
	}
	for _, id := range r.Aliases {
		if !identifier.MatchString(id) {
			return r, invalid
		}
	}
	if r.Withdrawn != nil {
		return r, nil
	}
	if len(r.Affected) == 0 {
		return r, invalid
	}
	for _, a := range r.Affected {
		for _, v := range a.Versions {
			if v == "" {
				return r, invalid
			}
		}
		// OSV allows affected entries without a package, such as repository-only
		// ranges. They cannot match a package coordinate and are never indexed.
		if a.Package.Ecosystem == "" && a.Package.Name == "" {
			continue
		}
		if a.Package.Ecosystem == "" || a.Package.Name == "" {
			return r, invalid
		}
		// Entries with neither versions nor ranges are legal OSV but cannot
		// match anything. Import counts and omits them instead of failing.
		for _, rg := range a.Ranges {
			if rg.Type == "" || len(rg.Events) == 0 {
				return r, invalid
			}
			for _, e := range rg.Events {
				if len(e) != 1 {
					return r, invalid
				}
				for _, v := range e {
					if v == "" {
						return r, invalid
					}
				}
			}
		}
	}
	return r, nil
}

type Match struct {
	ID       string   `json:"advisory_id"`
	IDs      []string `json:"osv_ids"`
	Aliases  []string `json:"aliases"`
	CVEs     []string `json:"cves"`
	Fixes    []string `json:"fixes"`
	Severity string   `json:"-"`
}

func highest(a, b string) string {
	levels := []string{"unknown", "low", "medium", "high", "critical"}
	if slices.Index(levels, b) > slices.Index(levels, a) {
		return b
	}
	return a
}

func (entry score) value() float64 {
	if len(entry.Score) > 1024 {
		return 0
	}
	if n, err := strconv.ParseFloat(entry.Score, 64); err == nil {
		return n
	}
	switch {
	case strings.HasPrefix(entry.Score, "CVSS:3.1/"):
		if v, err := cvss31.ParseVector(entry.Score); err == nil {
			return v.BaseScore()
		}
	case strings.HasPrefix(entry.Score, "CVSS:3.0/"):
		if v, err := cvss30.ParseVector(entry.Score); err == nil {
			return v.BaseScore()
		}
	case strings.HasPrefix(entry.Score, "CVSS:4.0/"):
		if v, err := cvss4.ParseVector(entry.Score); err == nil {
			return v.Score()
		}
	case entry.Type == "CVSS_V2":
		if v, err := cvss2.ParseVector(entry.Score); err == nil {
			return v.BaseScore()
		}
	}
	return 0
}

func severity(s specific, scores []score) string {
	label := strings.ToLower(s.Severity)
	if label == "moderate" {
		label = "medium"
	}
	result := highest("unknown", label)
	for _, entry := range scores {
		v := entry.value()
		if v > 10 || v <= 0 {
			continue
		}
		switch {
		case v >= 9 && entry.Type != "CVSS_V2":
			result = highest(result, "critical")
		case v >= 7:
			result = highest(result, "high")
		case v >= 4:
			result = highest(result, "medium")
		case v > 0:
			result = highest(result, "low")
		}
	}
	return result
}

// A fixed endpoint is excluded. A last_affected endpoint is included.
// Unsupported events never silently become open-ended vulnerability ranges.
func (rg intervals) match(eco string, v *semver.Version) (hit bool, fixes []string, gap bool) {
	if rg.Type != "ECOSYSTEM" && !(rg.Type == "SEMVER" && (eco == "npm" || eco == "Go" || eco == "crates.io" || eco == "Packagist")) {
		return false, nil, true
	}
	// OSV producers may serialize events out of order. Sort parsed bounds
	// rather than comparing their spellings or mutating the stored record.
	type event struct {
		op, raw string
		bound   *semver.Version // nil is the special introduced "0" sentinel
	}
	events := make([]event, 0, len(rg.Events))
	endpoint := ""
	for _, e := range rg.Events {
		for op, raw := range e {
			if op != "introduced" {
				if op != "fixed" && op != "last_affected" || endpoint != "" && endpoint != op {
					return false, nil, true
				}
				endpoint = op
			}
			item := event{op: op, raw: raw}
			if op != "introduced" || raw != "0" {
				item.bound = parseVersion(eco, raw)
				if item.bound == nil {
					return false, nil, true
				}
			}
			events = append(events, item)
		}
	}
	slices.SortStableFunc(events, func(a, b event) int {
		if a.bound == b.bound {
			return 0
		}
		if a.bound == nil {
			return -1
		}
		if b.bound == nil {
			return 1
		}
		return a.bound.Compare(b.bound)
	})
	open, started := false, false
	for _, item := range events {
		op, raw := item.op, item.raw
		cmp := 1
		if item.bound != nil {
			cmp = v.Compare(item.bound)
		}
		switch op {
		case "introduced":
			if open {
				return false, nil, true
			}
			open = true
			started = cmp >= 0
		case "fixed", "last_affected":
			if !open {
				return false, nil, true
			}
			if started && (cmp < 0 || op == "last_affected" && cmp == 0) {
				hit = true
				if op == "fixed" {
					fixes = append(fixes, raw)
				}
			}
			open = false
		}
	}
	return hit || open && started, fixes, false
}

func (r record) match(eco string, v *semver.Version) (Match, bool, bool) {
	m := Match{ID: r.ID, IDs: []string{r.ID}, Aliases: slices.Clone(r.Aliases), Severity: severity(r.Specific, r.Severity)}
	hit, gap := false, false
	for _, a := range r.Affected {
		found := false
		for _, raw := range a.Versions {
			ver := parseVersion(eco, raw)
			if ver == nil {
				gap = true
			} else if v.Compare(ver) == 0 {
				found = true
			}
		}
		for _, rg := range a.Ranges {
			yes, fixes, bad := rg.match(eco, v)
			gap = gap || bad
			found = found || yes
			m.Fixes = append(m.Fixes, fixes...)
		}
		if found {
			hit = true
			m.Severity = highest(m.Severity, severity(a.Specific, a.Severity))
		}
	}
	return m, hit, gap
}

func unique(s []string) []string { slices.Sort(s); return slices.Compact(s) }

// Union matching IDs and aliases transitively within this package/version.
func merge(matches []Match) []Match {
	parent := map[string]string{}
	root := func(id string) string {
		for parent[id] != "" {
			id = parent[id]
		}
		return id
	}
	for _, m := range matches {
		for _, alias := range m.Aliases {
			a, b := root(m.ID), root(alias)
			if a != b {
				parent[b] = a
			}
		}
	}
	groups := map[string]*Match{}
	for _, m := range matches {
		k := root(m.ID)
		g := groups[k]
		if g == nil {
			g = &Match{Severity: "unknown", Aliases: []string{}, CVEs: []string{}, Fixes: []string{}}
			groups[k] = g
		}
		g.IDs = append(g.IDs, m.ID)
		g.Aliases = append(g.Aliases, m.Aliases...)
		g.Fixes = append(g.Fixes, m.Fixes...)
		g.Severity = highest(g.Severity, m.Severity)
	}
	var out []Match
	for _, g := range groups {
		g.IDs = unique(g.IDs)
		g.ID = g.IDs[0]
		g.Aliases = unique(g.Aliases)
		g.Fixes = unique(g.Fixes)
		for _, id := range slices.Concat(g.IDs, g.Aliases) {
			if strings.HasPrefix(id, "CVE-") {
				g.CVEs = append(g.CVEs, id)
			}
		}
		g.CVEs = unique(g.CVEs)
		out = append(out, *g)
	}
	slices.SortFunc(out, func(a, b Match) int { return strings.Compare(a.ID, b.ID) })
	return out
}
