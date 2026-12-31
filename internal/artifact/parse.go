package artifact

import (
	"bytes"
	"errors"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"
)

type Location struct {
	Line   int `json:"line"`
	Column int `json:"column"`
}

type Artifact struct {
	Path, Skill, Text string
	Markdown, Binary  bool
	BodyLine          int
	Bash              []Location
}

func Dependency(p string) bool { return Ecosystem(p) != "" }

// Ecosystem also classifies recognized formats that cannot yield pins, so
// an unsupported manifest still contributes to the coverage denominator.
func Ecosystem(p string) string {
	name := strings.ToLower(path.Base(p))
	switch name {
	case "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb":
		return "npm"
	case "pyproject.toml", "pipfile", "pipfile.lock", "poetry.lock", "uv.lock", "setup.py", "setup.cfg":
		return "PyPI"
	case "go.mod", "go.sum":
		return "Go"
	case "cargo.toml", "cargo.lock":
		return "crates.io"
	case "pom.xml", "build.gradle", "build.gradle.kts":
		return "Maven"
	case "packages.config", "packages.lock.json":
		return "NuGet"
	case "gemfile", "gemfile.lock":
		return "RubyGems"
	case "composer.json", "composer.lock":
		return "Packagist"
	}
	if strings.HasSuffix(name, ".csproj") {
		return "NuGet"
	}
	if strings.HasPrefix(name, "requirements") && (strings.HasSuffix(name, ".txt") || strings.HasSuffix(name, ".in")) {
		return "PyPI"
	}
	return ""
}

func Parse(p, skill string, data []byte) (Artifact, error) {
	ext := strings.ToLower(path.Ext(p))
	a := Artifact{Path: p, Skill: skill, Markdown: ext == ".md" || ext == ".markdown" || ext == ".mdx", BodyLine: 1}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) || bytes.HasPrefix(data, []byte("\x7fELF")) || bytes.HasPrefix(data, []byte("PK\x03\x04")) {
		a.Binary = true
		if a.Markdown || ext == ".yaml" || ext == ".yml" {
			return a, errors.New("expected UTF-8 text")
		}
		return a, nil
	}
	a.Text = string(data)
	if !a.Markdown {
		return a, nil
	}
	first, rest, _ := strings.Cut(a.Text, "\n")
	if strings.TrimRight(first, " \t\r") != "---" {
		return a, nil
	}
	size := 0
	for line := range strings.Lines(rest) {
		a.BodyLine++
		marker := strings.TrimRight(line, " \t\r\n")
		if marker == "---" || marker == "..." {
			a.BodyLine++
			return a, metadata(&a, rest[:size])
		}
		size += len(line)
		if size > 64<<10 {
			return a, errors.New("frontmatter exceeds 64 KiB")
		}
	}
	a.BodyLine = 1
	return a, errors.New("unterminated frontmatter")
}

// Accept comma-separated names and conventional space-separated tool
// identifiers. Arbitrary lowercase prose is not a list of tool names.
var toolList = regexp.MustCompile(`^(?:[A-Z]|mcp__|(?i:bash))[A-Za-z0-9_.:-]*(\([^()]*\))?([, \t]+(?:[A-Z]|mcp__|(?i:bash))[A-Za-z0-9_.:-]*(\([^()]*\))?)*$`)
var bash = regexp.MustCompile(`(?i)(^|[, \t])Bash\(\s*\*\s*\)($|[, \t])`)

func metadata(a *Artifact, src string) error {
	var doc yaml.Node
	invalid := errors.New("invalid or unsupported YAML frontmatter")
	if err := yaml.Unmarshal([]byte(src), &doc); err != nil {
		return invalid
	}
	if len(doc.Content) == 0 {
		return nil
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return invalid
	}
	seen := map[string]bool{}
	for i := 0; i < len(root.Content); i += 2 {
		key, val := root.Content[i], root.Content[i+1]
		if key.Kind != yaml.ScalarNode || seen[key.Value] || key.Value == "<<" {
			return invalid
		}
		seen[key.Value] = true
		if key.Value != "allowed-tools" {
			continue
		}
		items := []*yaml.Node{val}
		if val.Kind == yaml.SequenceNode {
			items = val.Content
		}
		for _, n := range items {
			if n.Kind != yaml.ScalarNode || n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0 {
				return invalid
			}
			s := strings.TrimSpace(n.Value)
			if toolList.MatchString(s) && bash.MatchString(s) {
				a.Bash = append(a.Bash, Location{Line: n.Line + 1, Column: n.Column})
			}
		}
	}
	return nil
}
