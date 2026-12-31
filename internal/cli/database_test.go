package cli

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/scholarly360/SkillVigil/internal/advisory"
	"github.com/scholarly360/SkillVigil/internal/engine"
)

func cache(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, k := range []string{"XDG_CACHE_HOME", "HOME", "LocalAppData"} {
		t.Setenv(k, dir)
	}
	t.Setenv("SKILLVIGIL_DB_PATH", "")
	p, err := advisory.DefaultPath()
	if err != nil || !strings.HasPrefix(p, dir) {
		t.Fatalf("not an isolated cache: %q", p)
	}
	return dir
}

func command(t *testing.T, want int, args ...string) []byte {
	t.Helper()
	var out, diag bytes.Buffer
	app := application{now: func() time.Time { return time.Date(2026, 1, 4, 0, 0, 0, 0, time.UTC) }, updates: rejectRequests(t)}
	code := app.run(t.Context(), args, &out, &diag)
	if code != want || code != 2 && diag.Len() > 0 || code == 2 && diag.Len() == 0 {
		t.Fatalf("%v exit %d: %s %s", args, code, &out, &diag)
	}
	return out.Bytes()
}

func TestOfflineWorkflow(t *testing.T) {
	dir := cache(t)
	target := "../../testdata/dependencies"
	if !bytes.Contains(command(t, 0, "db", "status"), []byte("missing")) {
		t.Fatal("expected missing cache")
	}
	command(t, 2, "db", "verify")
	command(t, 3, "scan", target, "--offline")
	command(t, 0, "scan", target, "--skip-cve")
	for _, eco := range []string{"npm", "PyPI"} {
		raw, err := os.ReadFile(filepath.Join("../../testdata/osv", eco, "example.json"))
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		w, err := z.Create("test.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err = z.Close(); err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(dir, eco+".zip")
		if err = os.WriteFile(file, buf.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		command(t, 0, "db", "import", file, "--ecosystem", eco)
		if eco == "npm" {
			var partial engine.Report
			data := command(t, 3, "scan", target, "--format", "json")
			if err := json.Unmarshal(data, &partial); err != nil {
				t.Fatal(err)
			}
			stats := partial.Coverage["cve"].Ecosystems
			if len(stats) != 2 || stats["npm"].Status != "complete" || stats["npm"].Packages != 1 || stats["PyPI"].Status != "incomplete" || stats["PyPI"].Checked != 0 || partial.Decision != "BLOCK" {
				t.Fatal(string(data))
			}
			out := command(t, 3, "scan", target)
			if !bytes.Contains(out, []byte("BLOCK")) || !bytes.Contains(out, []byte("lacks PyPI")) {
				t.Fatal(string(out))
			}
		}
	}
	portable := filepath.Join(dir, "portable.db")
	command(t, 0, "db", "export", portable)
	command(t, 0, "db", "import", portable)
	verified := command(t, 0, "db", "verify", "--format", "json", "--db", portable)
	var m advisory.Metadata
	if json.Unmarshal(verified, &m) != nil || m.Status != "verified" || len(m.Ecosystems) != 2 {
		t.Fatal(string(verified))
	}
	before, err := os.ReadFile(portable)
	if err != nil {
		t.Fatal(err)
	}
	one := command(t, 1, "scan", target, "--db", portable, "--format", "json", "--workers", "1")
	many := command(t, 1, "scan", target, "--db", portable, "--format", "json", "--workers", "4")
	var r engine.Report
	if !bytes.Equal(one, many) || json.Unmarshal(one, &r) != nil || r.Counts.Packages != 2 || len(r.Findings) != 2 || r.Coverage["cve"].Checked != 2 || r.Coverage["cve"].Status != "complete" {
		t.Fatal(string(one))
	}
	npm, py := r.Findings[0], r.Findings[1]
	for _, eco := range []string{"npm", "PyPI"} {
		c := r.Coverage["cve"].Ecosystems[eco]
		if c == nil || c.Checked != 1 || c.Files != 1 || c.Packages != 1 || c.Status != "complete" {
			t.Fatal(c)
		}
	}
	if npm.Line != 7 || npm.ID != "SYNTHETIC-NPM-1" || npm.Package.Kind != "resolved" || npm.Fixes[0] != "1.1.0" || py.Line != 2 || py.Severity != "unknown" || py.Package.Kind != "declared" {
		t.Fatal(string(one))
	}
	command(t, 0, "scan", target, "--fail-on", "critical")
	config := filepath.Join(dir, "trusted.json")
	if err = os.WriteFile(config, []byte(`{"db_path":"portable.db"}`), 0600); err != nil {
		t.Fatal(err)
	}
	command(t, 1, "scan", target, "--config", config)
	command(t, 2, "scan", dir, "--config", config)
	missing := filepath.Join(dir, "missing.db")
	t.Setenv("SKILLVIGIL_DB_PATH", missing)
	command(t, 2, "scan", target, "--config", config)
	command(t, 1, "scan", target, "--db", portable)
	command(t, 2, "db", "status")
	if _, err = os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("override created")
	}
	t.Setenv("SKILLVIGIL_DB_PATH", portable)
	command(t, 2, "db", "import", portable)
	command(t, 1, "scan", target, "--config", missing)
	command(t, 2, "scan", target, "--db", config)
	command(t, 2, "scan", target, "--db=")
	command(t, 2, "db", "export", portable)
	after, err := os.ReadFile(portable)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("override mutated")
	}
}

func TestGapReporting(t *testing.T) {
	dir := cache(t)
	for _, args := range [][]string{{"db"}, {"db", "update", "--offline"}, {"db", "status", "--ecosystem", "npm"}, {"db", "import"}, {"db", "verify", "unexpected"}, {"scan", dir, "--db", "x", "--skip-cve"}} {
		command(t, 2, args...)
	}
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("lib>=2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("---\nallowed-tools: Bash(*)\n---"), 0600); err != nil {
		t.Fatal(err)
	}
	out := command(t, 3, "scan", dir, "--offline")
	if !strings.Contains(string(out), "BLOCK") {
		t.Fatal(string(out))
	}
}

func TestStrictConfig(t *testing.T) {
	dir := cache(t)
	cfg := filepath.Join(dir, "config.json")
	for _, raw := range []string{`{"db_path":"a","db_path":"b"}`, `{"db_path":"a","other":true}`, strings.Repeat(" ", 65536) + `{"db_path":"a"}`} {
		if err := os.WriteFile(cfg, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := (databaseFlags{config: cfg}).resolve(""); err == nil {
			t.Fatal("accepted invalid config")
		}
	}
	var skipped engine.Report
	if err := json.Unmarshal(command(t, 0, "scan", "../../testdata/dependencies", "--skip-cve", "--format", "json"), &skipped); err != nil {
		t.Fatal(err)
	}
	for _, eco := range []string{"npm", "PyPI"} {
		c := skipped.Coverage["cve"].Ecosystems[eco]
		if c == nil || c.Status != "skipped" || c.Files != 1 || c.Checked != 0 {
			t.Fatal(c)
		}
	}
}
