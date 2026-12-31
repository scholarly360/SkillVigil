package artifact

import (
	"strings"
	"testing"
)

func TestMetadata(t *testing.T) {
	for _, tc := range []struct {
		body    string
		line    int
		invalid bool
	}{
		{"allowed-tools: Bash(*)", 2, false},
		{"allowed-tools: [Read, 'Bash(*)']", 2, false},
		{"allowed-tools:\r\n  - Read\r\n  - Bash(*)", 4, false},
		{"allowed-tools: Read, Bash(*)", 2, false},
		{"allowed-tools: Bash(git status)", 0, false},
		{"description: 'allowed-tools: Bash(*)'", 0, false},
		{"allowed-tools: 'Do not allow Bash(*) here'", 0, false},
		{"allowed-tools: [", 0, true},
		{"allowed-tools: Read\nallowed-tools: Bash(*)", 0, true},
		{"allowed-tools: {x: Bash(*)}", 0, true},
		{"name: " + strings.Repeat("x", 65536), 0, true},
	} {
		a, err := Parse("SKILL.md", ".", []byte("\ufeff---\r\n"+tc.body+"\r\n---\r\nBody"))
		if (err != nil) != tc.invalid || tc.line == 0 && len(a.Bash) > 0 || tc.line != 0 && (len(a.Bash) != 1 || a.Bash[0].Line != tc.line) {
			t.Errorf("case %.40s: %v %v", tc.body, a.Bash, err)
		}
	}
}

func TestClassification(t *testing.T) {
	for _, s := range []string{"x\x00", "PK\x03\x04", "\x7fELF", "\xff"} {
		a, err := Parse("data", "", []byte(s))
		if err != nil || !a.Binary {
			t.Fatal(a, err)
		}
		if _, err = Parse("x.MD", "", []byte(s)); err == nil {
			t.Fatal("accepted invalid markdown")
		}
	}
	if _, err := Parse("SKILL.md", "", []byte("---\nname: test")); err == nil {
		t.Fatal("missing closing delimiter")
	}
	for _, name := range []string{"go.mod", "a/requirements-dev.txt", "package-lock.json", "Cargo.lock", "Gemfile", "lib.csproj"} {
		if !Dependency(name) {
			t.Error(name)
		}
	}
	if Dependency("README.md") {
		t.Fatal("not dependency")
	}
}
