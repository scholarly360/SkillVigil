package dependency

import (
	"github.com/scholarly360/SkillVigil/internal/artifact"
	"testing"
)

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		file, text, name, version, kind string
		line                            int
	}{
		{"package-lock.json", `{"lockfileVersion":2,"packages":{"":{},"node_modules/a/node_modules/@scope/b":{
 "version":"1.0.1"}}}`, "@scope/b", "1.0.1", "resolved", 2},
		{"npm-shrinkwrap.json", `{"packages":{"node_modules/alias":{"name":"Real","version":"1.2.3"}},"lockfileVersion":3}`, "real", "1.2.3", "resolved", 1},
		{"package.json", `{"dependencies":{"X":"1.2.3"}}`, "x", "1.2.3", "declared", 1},
		{"requirements-dev.txt", "# Example\r\n  Lib._a[extra] == 1.0rc1  # pin\r\n", "lib-a", "1.0rc1", "declared", 2},
		{"go.mod", "module example.org/m\nrequire example.org/a v1.2.3\n", "example.org/a", "v1.2.3", "declared", 2},
		{"Cargo.lock", `version = 3
[[package]]
name = "lib"
version = "1.2.3"
source = "registry+https://github.com/rust-lang/crates.io-index"`, "lib", "1.2.3", "resolved", 4},
		{"pom.xml", `<project><dependencies><dependency><groupId>test</groupId><artifactId>a</artifactId><version>1.1</version></dependency></dependencies></project>`, "test:a", "1.1", "declared", 1},
		{"packages.config", `<packages><package id="Demo" version="1.0" /></packages>`, "demo", "1.0", "declared", 1},
		{"Gemfile.lock", "GEM\n  specs:\n    lib (1.0)\n", "lib", "1.0", "resolved", 3},
		{"composer.lock", `{"packages":[{"name":"Demo/Lib","version":"1.2.3"}]}`, "demo/lib", "1.2.3", "resolved", 1},
	} {
		inv := Parse(artifact.Artifact{Path: tc.file, Text: tc.text})
		if inv.Gap != "" || len(inv.Pins) != 1 {
			t.Error(tc.file, inv)
			continue
		}
		p := inv.Pins[0]
		if p.Name != tc.name || p.Version != tc.version || p.Kind != tc.kind || p.Line != tc.line || p.Column < 1 {
			t.Error(tc.file, p)
		}
	}
}

func TestGaps(t *testing.T) {
	for _, tc := range [][2]string{
		{"go.sum", "example.org/a v1.2.3 h1:synthetic"}, {"requirements.txt", "x==1.*\n-r file.txt\nx>=2"},
		{"package-lock.json", `{"lockfileVersion":1,"packages":{}}`},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/thing":{"link":true}}}`},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{},"packages":{}}`},
		{"package-lock.json", "{"}, {"pom.xml", "<project>"}, {"Cargo.lock", "x="}, {"unknown", ""},
	} {
		inv := Parse(artifact.Artifact{Path: tc[0], Text: tc[1]})
		if len(inv.Pins) != 0 || inv.Gap == "" {
			t.Error(tc, inv)
		}
	}
}
