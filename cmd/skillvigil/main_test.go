package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/scholarly360/SkillVigil/internal/engine"
)

func TestExecutable(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "skillvigil.exe")
	build := exec.CommandContext(t.Context(), "go", "build", "-o", exe, ".")
	build.Env = append(os.Environ(), "GOPROXY=off", "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	cache := t.TempDir()
	for _, key := range []string{"XDG_CACHE_HOME", "HOME", "LocalAppData"} {
		t.Setenv(key, cache)
	}
	t.Setenv("SKILLVIGIL_DB_PATH", "")
	run := func(want int, args ...string) []byte {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), exe, args...)
		cmd.Dir = "../.."
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != want || want != 2 && stderr.Len() != 0 && !bytes.HasPrefix(stderr.Bytes(), []byte("warning: ")) {
			t.Fatalf("%v: %v %s %s", args, err, &stdout, &stderr)
		}
		return stdout.Bytes()
	}
	clean := run(0, "scan", "testdata/clean", "--offline", "--skip-cve")
	if !bytes.Contains(clean, []byte("0 findings")) {
		t.Fatal(string(clean))
	}
	args := []string{"scan", "testdata/review", "--offline", "--skip-cve", "--format", "json", "--workers"}
	one := run(1, append(args, "1")...)
	many := run(1, append(args, "4")...)
	var r engine.Report
	if !bytes.Equal(one, many) || json.Unmarshal(one, &r) != nil || len(r.Findings) != 1 || r.Findings[0].RuleID != "SV-PERM-001" || r.Findings[0].Line != 4 {
		t.Fatal(string(one))
	}
	run(2, "scan", "testdata/clean", "--workers", "0")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	run(3, "scan", dir, "--offline")
	for _, eco := range []string{"npm", "PyPI"} {
		raw, err := os.ReadFile(filepath.Join("../../testdata/osv", eco, "example.json"))
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(cache, eco+".zip")
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		w, err := z.Create("fixture.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err = z.Close(); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(file, buf.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
		run(0, "db", "import", file, "--ecosystem", eco)
	}
	run(0, "db", "verify")
	portable := filepath.Join(cache, "portable.db")
	run(0, "db", "export", portable)
	data := run(1, "scan", "testdata/dependencies", "--offline", "--db", portable, "--format", "json")
	var deps engine.Report
	if json.Unmarshal(data, &deps) != nil || deps.Counts.Packages != 2 || len(deps.Findings) != 2 || deps.Findings[0].ID != "SYNTHETIC-NPM-1" || deps.Findings[1].ID != "SYNTHETIC-PYPI-1" {
		t.Fatal(string(data))
	}
	run(2, "db", "update", "--db", portable)
}
