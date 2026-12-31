package cli

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scholarly360/SkillVigil/internal/advisory"
	"github.com/scholarly360/SkillVigil/internal/engine"
	"github.com/scholarly360/SkillVigil/internal/updater"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func rejectRequests(t *testing.T) updater.Service {
	return updater.Service{Transport: roundTrip(func(*http.Request) (*http.Response, error) {
		t.Error("unexpected network request")
		return nil, io.ErrUnexpectedEOF
	})}
}

func snapshotsForTest(t *testing.T) map[string][]byte {
	t.Helper()
	result := map[string][]byte{}
	for _, eco := range []string{"npm", "PyPI", "Go", "crates.io", "Maven", "NuGet", "RubyGems", "Packagist"} {
		var buf bytes.Buffer
		z := zip.NewWriter(&buf)
		w, err := z.Create("synthetic.json")
		if err != nil {
			t.Fatal(err)
		}
		if _, err = fmt.Fprintf(w, `{"id":"TEST-1","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":%q,"name":"dummy"},"versions":["1.0.0"]}]}`, eco); err != nil {
			t.Fatal(err)
		}
		if err = z.Close(); err != nil {
			t.Fatal(err)
		}
		result["https://osv-vulnerabilities.storage.googleapis.com/"+eco+"/all.zip"] = buf.Bytes()
	}
	return result
}

func fixtureResponse(b []byte) *http.Response {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b))}
}

func TestProvisionAndReuse(t *testing.T) {
	dir := cache(t)
	fixtures := snapshotsForTest(t)
	calls := map[string]int{}
	now := time.Date(2026, 1, 8, 0, 0, 0, 0, time.UTC)
	app := application{now: func() time.Time { return now }, updates: updater.Service{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		url := r.URL.String()
		b, ok := fixtures[url]
		if !ok || r.Method != "GET" || r.Body != nil || len(r.Header) != 0 {
			t.Errorf("unexpected request %v", r)
			return nil, io.ErrUnexpectedEOF
		}
		calls[url]++
		return fixtureResponse(b), nil
	})}}
	var out, diag bytes.Buffer
	run := func(code int, args ...string) {
		t.Helper()
		out.Reset()
		diag.Reset()
		got := app.run(t.Context(), args, &out, &diag)
		if got != code {
			t.Fatalf("%v: got %d, want %d: %s %s", args, got, code, &out, &diag)
		}
	}
	assertCalls := func(n int) {
		t.Helper()
		for url := range fixtures {
			if calls[url] != n {
				t.Fatalf("%s: got %d requests, expected %d", url, calls[url], n)
			}
		}
	}
	clean := "../../testdata/clean"
	deps := "../../testdata/dependencies"
	run(0, "help")
	run(0, "version")
	run(0, "rules", "list")
	run(0, "db", "status")
	run(0, "scan", deps, "--skip-cve")
	run(3, "scan", deps, "--offline")
	run(2, "scan", clean, "--db", filepath.Join(dir, "missing"))
	run(2, "scan", clean, "--workers", "0")
	run(2, "scan", filepath.Join(dir, "absent"))
	for _, arg := range []string{"--offline", "--skip-cve", "--db=invalid"} {
		run(2, "scan", clean, "--update-db", arg)
	}
	assertCalls(0)
	// Even a dependency-free target provisions the entire fixed set.
	run(0, "scan", clean, "--format", "json")
	assertCalls(1)
	if !strings.Contains(diag.String(), "downloading") || strings.Contains(diag.String(), "warning:") {
		t.Fatal(diag.String())
	}
	var r engine.Report
	if json.Unmarshal(out.Bytes(), &r) != nil || len(r.Database.Ecosystems) != 8 {
		t.Fatal(out.String())
	}
	for eco, m := range r.Database.Ecosystems {
		if m.Source != advisory.SnapshotURL(eco) || m.AgeDays != 7 || m.Stale {
			t.Fatal(m)
		}
	}
	run(0, "scan", deps)
	run(0, "scan", deps, "--offline")
	now = now.Add(time.Second)
	run(0, "scan", clean, "--format", "json")
	if !strings.Contains(diag.String(), "older than seven days") || !bytes.Contains(out.Bytes(), []byte(`"stale":true`)) {
		t.Fatal(diag.String(), out.String())
	}
	portable := filepath.Join(dir, "snapshot.db")
	run(0, "db", "export", portable)
	managed, err := advisory.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	if err = os.Remove(managed); err != nil {
		t.Fatal(err)
	}
	run(0, "scan", deps, "--db", portable)
	run(0, "db", "verify", "--db", portable)
	t.Setenv("SKILLVIGIL_DB_PATH", portable)
	run(0, "scan", deps)
	run(2, "scan", deps, "--update-db")
	run(2, "db", "update")
	t.Setenv("SKILLVIGIL_DB_PATH", "")
	cfg := filepath.Join(dir, "trusted.json")
	if err = os.WriteFile(cfg, []byte(`{"db_path":"snapshot.db"}`), 0600); err != nil {
		t.Fatal(err)
	}
	run(0, "scan", clean, "--config", cfg)
	if err = os.WriteFile(managed, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	run(2, "scan", clean)
	assertCalls(1)
	run(0, "db", "update", "--format", "json")
	if !json.Valid(out.Bytes()) {
		t.Fatal(out.String())
	}
	assertCalls(2)
	run(0, "scan", deps, "--update-db")
	assertCalls(3)
}

func TestConcurrentBootstrap(t *testing.T) {
	cache(t)
	fixtures := snapshotsForTest(t)
	var calls atomic.Int32
	app := application{now: time.Now, updates: updater.Service{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls.Add(1)
		return fixtureResponse(fixtures[r.URL.String()]), nil
	})}}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			var diag bytes.Buffer
			if code := app.run(t.Context(), []string{"scan", "../../testdata/clean"}, io.Discard, &diag); code != 0 {
				t.Error(code, diag.String())
			}
		})
	}
	wg.Wait()
	if int(calls.Load()) != len(fixtures) {
		t.Fatal(calls.Load())
	}
}

func TestInterruptedRefresh(t *testing.T) {
	cache(t)
	fixtures := snapshotsForTest(t)
	calls := 0
	fail := false
	app := application{now: time.Now, updates: updater.Service{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		resp := fixtureResponse(fixtures[r.URL.String()])
		if fail && strings.Contains(r.URL.Path, "/Go/") {
			resp.ContentLength++
		}
		return resp, nil
	})}}
	p, err := advisory.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	run := func(want int, args ...string) {
		t.Helper()
		if code := app.run(t.Context(), args, io.Discard, io.Discard); code != want {
			t.Fatal(code, args)
		}
	}
	run(0, "db", "update")
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	calls = 0
	fail = true
	run(2, "db", "update")
	if calls != 5 {
		t.Fatalf("expected two successful requests and three attempts, got %d", calls)
	}
	after, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("last database changed", err)
	}
	run(0, "scan", "../../testdata/clean")
	if calls != 5 {
		t.Fatal("unexpected refresh")
	}
	if tmp, _ := filepath.Glob(filepath.Join(filepath.Dir(p), "osv.db.tmp-*")); len(tmp) > 0 {
		t.Fatal(tmp)
	}
}

func TestFailedBootstrapRecovery(t *testing.T) {
	cache(t)
	fixtures := snapshotsForTest(t)
	invalid := true
	app := application{now: time.Now, updates: updater.Service{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if invalid {
			return fixtureResponse([]byte("not a ZIP")), nil
		}
		return fixtureResponse(fixtures[r.URL.String()]), nil
	})}}
	var out bytes.Buffer
	args := []string{"scan", "../../testdata/dependencies", "--format", "json"}
	if code := app.run(t.Context(), args, &out, io.Discard); code != 3 || !json.Valid(out.Bytes()) {
		t.Fatal(code, out.String())
	}
	p, _ := advisory.DefaultPath()
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	invalid = false
	if code := app.run(t.Context(), args, io.Discard, io.Discard); code != 0 {
		t.Fatal(code)
	}
}

func TestRetryAndInvalidReplacement(t *testing.T) {
	cache(t)
	fixtures := snapshotsForTest(t)
	calls := 0
	bad := false
	app := application{now: time.Now, updates: updater.Service{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			// A larger partial response must not leave a tail after retry.
			resp := fixtureResponse(bytes.Repeat([]byte("x"), 4096))
			resp.ContentLength++
			return resp, nil
		}
		if bad && strings.Contains(r.URL.Path, "/Packagist/") {
			return fixtureResponse(fixtures[advisory.SnapshotURL("npm")]), nil
		}
		return fixtureResponse(fixtures[r.URL.String()]), nil
	})}}
	var diag bytes.Buffer
	if code := app.run(t.Context(), []string{"db", "update"}, io.Discard, &diag); code != 0 || calls != 9 || !strings.Contains(diag.String(), "retry 1") {
		t.Fatal(code, calls, diag.String())
	}
	p, _ := advisory.DefaultPath()
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	bad = true
	if code := app.run(t.Context(), []string{"scan", "../../testdata/clean", "--update-db"}, io.Discard, io.Discard); code != 2 {
		t.Fatal(code)
	}
	after, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("bad final ecosystem replaced previous database", err)
	}
}

func TestLockCancellation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "osv.db")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	entered := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- advisory.Refresh(ctx, p, false, func(ctx context.Context, _ string, _ *os.File) error { close(entered); <-ctx.Done(); return ctx.Err() })
	}()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal(err)
	}
	waiter, stop := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer stop()
	if err := advisory.Refresh(waiter, p, false, func(context.Context, string, *os.File) error { t.Error("writer bypassed lock"); return io.EOF }); err != context.DeadlineExceeded {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("ignored cancellation")
	}
}
