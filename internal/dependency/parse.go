// Package dependency extracts package coordinates without resolving or installing software.
package dependency

import (
	"encoding/xml"
	"io"
	"path"
	"regexp"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"golang.org/x/mod/modfile"

	"github.com/scholarly360/SkillVigil/internal/advisory"
	"github.com/scholarly360/SkillVigil/internal/artifact"
)

type Pin struct {
	advisory.Package
	artifact.Location
}

type Inventory struct {
	Pins []Pin
	Gap  string
}

func (inv *Inventory) add(eco, name, version, kind string, line, col int) {
	name = advisory.Normalize(eco, name)
	if name == "" || version == "" || len(version) > 256 {
		inv.Gap = "unresolved dependency"
		return
	}
	if len(inv.Pins) >= 50000 {
		inv.Gap = "dependency limit exceeded"
		return
	}
	inv.Pins = append(inv.Pins, Pin{advisory.Package{Ecosystem: eco, Name: name, Version: version, Kind: kind}, artifact.Location{Line: line, Column: col}})
}

var requirement = regexp.MustCompile(`^([a-zA-Z0-9][a-zA-Z0-9._-]*)(?:\[[A-Za-z0-9,._ -]+\])?[ \t]*==[ \t]*([a-zA-Z0-9._!+-]+)$`)
var gem = regexp.MustCompile(`^    ([A-Za-z0-9_.-]+) \(([^() ]+)\)$`)
var versionLine = regexp.MustCompile(`^\s*version\s*=`)
var hashOptions = regexp.MustCompile(`(?:[ \t]+--hash(?:=|[ \t]+)(?:sha256|sha384|sha512):[a-fA-F0-9]+)+$`)

// Join pip continuations before extracting pins. Hashes describe allowed
// distributions and do not establish an installed version.
func (inv *Inventory) requirements(text string) {
	var logical strings.Builder
	n, start, col := 0, 0, 0
	for raw := range strings.Lines(text) {
		n++
		line := strings.TrimRight(raw, "\r\n")
		if logical.Len() == 0 {
			start = n
			col = len(line) - len(strings.TrimLeft(line, " \t")) + 1
		}
		if strings.HasSuffix(line, "\\") && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			logical.WriteString(strings.TrimSuffix(line, "\\"))
			continue
		}
		logical.WriteString(line)
		line, _, _ = strings.Cut(logical.String(), "#")
		logical.Reset()
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if suffix := hashOptions.FindStringIndex(line); suffix != nil {
			line = line[:suffix[0]]
		}
		match := requirement.FindStringSubmatch(line)
		if match == nil {
			inv.Gap = "unsupported or unpinned PyPI requirement"
			continue
		}
		inv.add("PyPI", match[1], match[2], "declared", start, col)
	}
	if logical.Len() != 0 {
		inv.Gap = "unterminated requirement continuation"
	}
}

func Parse(a artifact.Artifact) Inventory {
	var inv Inventory
	name := strings.ToLower(path.Base(a.Path))
	switch {
	case a.Binary:
		inv.Gap = "unreadable dependency format"
	case name == "package-lock.json" || name == "npm-shrinkwrap.json" || name == "package.json" || name == "composer.lock":
		if !inv.json(name, a.Text) {
			inv.Pins = nil
			inv.Gap = "invalid or unsupported dependency JSON"
		}
	case strings.HasPrefix(name, "requirements"):
		inv.requirements(a.Text)
	case name == "go.mod":
		m, err := modfile.Parse("go.mod", []byte(a.Text), nil)
		if err != nil || m.Module == nil {
			inv.Gap = "invalid Go module"
			break
		}
		if len(m.Replace) > 0 || len(m.Exclude) > 0 {
			inv.Gap = "Go module replacements or exclusions"
		}
		for _, r := range m.Require {
			inv.add("Go", r.Mod.Path, r.Mod.Version, "declared", r.Syntax.Start.Line, r.Syntax.Start.LineRune)
		}
	case name == "go.sum":
		inv.Gap = "go.sum checksums do not establish installed versions"
	case name == "cargo.lock":
		var lock struct {
			Package []struct{ Name, Version, Source string }
		}
		if toml.Unmarshal([]byte(a.Text), &lock) != nil || len(lock.Package) == 0 {
			inv.Gap = "invalid Cargo lockfile"
			break
		}
		idx, n, versions := 0, 0, 0
		for line := range strings.Lines(a.Text) {
			n++
			if strings.TrimSpace(strings.SplitN(line, "#", 2)[0]) == "[[package]]" {
				idx++
				continue
			}
			if idx == 0 || idx > len(lock.Package) || !versionLine.MatchString(line) {
				continue
			}
			p := lock.Package[idx-1]
			versions++
			if p.Source == "" {
				continue
			}
			if p.Source != "registry+https://github.com/rust-lang/crates.io-index" && p.Source != "sparse+https://index.crates.io/" {
				inv.Gap = "unsupported Cargo source"
				continue
			}
			inv.add("crates.io", p.Name, p.Version, "resolved", n, 1)
		}
		if idx != len(lock.Package) || versions != idx {
			inv.Gap = "unsupported Cargo layout"
		}
	case name == "pom.xml" || name == "packages.config":
		inv.xml(name, a.Text)
	case name == "gemfile.lock":
		n := 0
		specs := false
		for raw := range strings.Lines(a.Text) {
			n++
			line := strings.TrimRight(raw, "\r\n")
			if line == "GIT" || line == "PATH" {
				inv.Gap = "unsupported RubyGems source"
			}
			if !strings.HasPrefix(line, " ") {
				specs = false
			}
			if line == "  specs:" {
				specs = true
				continue
			}
			if !specs || !strings.HasPrefix(line, "    ") || strings.HasPrefix(line, "     ") {
				continue
			}
			m := gem.FindStringSubmatch(line)
			if m == nil {
				inv.Gap = "unsupported RubyGems lock entry"
				continue
			}
			inv.add("RubyGems", m[1], m[2], "resolved", n, 5)
		}
		if len(inv.Pins) == 0 {
			inv.Gap = "no RubyGems versions found"
		}
	default:
		inv.Gap = "unsupported dependency file"
	}
	return inv
}

func (inv *Inventory) xml(name, text string) {
	d := xml.NewDecoder(strings.NewReader(text))
	root := ""
	depth := 0
	for {
		line, col := d.InputPos()
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			inv.Gap = "invalid dependency XML"
			return
		}
		switch tag := t.(type) {
		case xml.StartElement:
			depth++
			if depth == 1 {
				if root != "" {
					inv.Gap = "multiple XML roots"
					return
				}
				root = tag.Name.Local
			}
			if depth > 64 {
				inv.Gap = "dependency XML nesting limit"
				return
			}
			if name == "pom.xml" && tag.Name.Local == "dependency" {
				var dep struct {
					Group    string `xml:"groupId"`
					Artifact string `xml:"artifactId"`
					Version  string `xml:"version"`
				}
				if d.DecodeElement(&dep, &tag) != nil {
					inv.Gap = "invalid Maven dependency"
					return
				}
				depth--
				if dep.Group == "" || dep.Artifact == "" {
					inv.Gap = "invalid Maven coordinate"
					continue
				}
				inv.add("Maven", dep.Group+":"+dep.Artifact, strings.TrimSpace(dep.Version), "declared", line, col)
			}
			if name == "packages.config" && tag.Name.Local == "package" {
				var id, v string
				for _, attr := range tag.Attr {
					switch attr.Name.Local {
					case "id":
						id = attr.Value
					case "version":
						v = attr.Value
					}
				}
				inv.add("NuGet", id, v, "declared", line, col)
			}
		case xml.EndElement:
			depth--
		}
	}
	if name == "pom.xml" && root != "project" || name == "packages.config" && root != "packages" {
		inv.Gap = "unsupported dependency XML"
	}
}
