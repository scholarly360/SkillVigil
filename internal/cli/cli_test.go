package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scholarly360/SkillVigil/internal/discovery"
	"github.com/scholarly360/SkillVigil/internal/engine"
)

func TestCommands(t *testing.T) {
	cache(t)
	dir := t.TempDir()
	for _, tc := range []struct {
		args []string
		code int
		want string
	}{
		{[]string{"help"}, 0, "scan PATH"},
		{[]string{"rules", "list"}, 0, "SV-PERM-001"},
		{[]string{"version"}, 0, engine.Version},
		{[]string{"scan", "--format=json", dir, "--workers", "1", "--offline"}, 0, "schema_version"},
		{[]string{"scan", dir, "--workers", "17"}, 2, ""},
		{[]string{"scan", dir, "--format", "xml"}, 2, ""},
		{[]string{"scan", dir, "--fail-on", "none"}, 2, ""},
		{[]string{"scan", dir, "--bad=SENTINEL"}, 2, ""},
		{[]string{"scan", dir, dir}, 2, ""},
		{[]string{"scan"}, 2, ""},
		{[]string{"oops"}, 2, ""},
	} {
		var out, diag bytes.Buffer
		code := Run(t.Context(), tc.args, &out, &diag)
		if code != tc.code || !strings.Contains(out.String(), tc.want) || strings.Contains(diag.String(), "SENTINEL") {
			t.Error(tc, code, out.String(), diag.String())
		}
	}
}

func TestRedaction(t *testing.T) {
	cache(t)
	dir := t.TempDir()
	data := []byte("---\nname: [SENTINEL\n---\n-----BEGIN SYNTHETIC PRIVATE KEY-----\nSENTINEL")
	if err := os.WriteFile(filepath.Join(dir, "x.md"), data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "text"} {
		var b bytes.Buffer
		code := Run(t.Context(), []string{"scan", dir, "--format", format, "--offline"}, &b, &b)
		if code != 3 || strings.Contains(b.String(), "SENTINEL") || strings.Contains(b.String(), "-----BEGIN") || !strings.Contains(b.String(), "SV-SEC-001") {
			t.Error(code, b.String())
		}
	}
	s := render(engine.Report{Exclusions: []discovery.Issue{{Path: "\x1b[31m\n\u202e"}}})
	if strings.ContainsAny(s, "\x1b\u202e") || !strings.Contains(s, `\n`) {
		t.Error(s)
	}
}
