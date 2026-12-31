package advisory

import (
	"archive/zip"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func archive(t *testing.T, records ...string) string {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for i, r := range records {
		w, err := z.Create(fmt.Sprintf("%d.json", i))
		if err != nil {
			t.Fatal(err)
		}
		if _, err = fmt.Fprint(w, r); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "all.zip")
	if err := os.WriteFile(p, b.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func osv(id, eco, name, affected, extra string) string {
	return fmt.Sprintf(`{"schema_version":"1.7.0","id":%q,"modified":"2026-01-01T01:00:00+01:00","affected":[{"package":{"ecosystem":%q,"name":%q},%s}]%s}`, id, eco, name, affected, extra)
}

const ranges = `"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.1.0"},{"introduced":"1.2.0"},{"fixed":"1.3.0"}]}]`
const explicit = `"versions":["1.0.0"]`

func TestDatabase(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	path := filepath.Join(dir, "advisories.db")
	npm := archive(t,
		osv("TEST-A", "npm", "@demo/lib", ranges, `,"aliases":["CVE-2099-1234"],"database_specific":{"severity":"HIGH"}`),
		osv("TEST-B", "npm", "@demo/lib", explicit, `,"aliases":["CVE-2099-1234","TEST-C"]`),
		osv("TEST-C", "npm", "@demo/lib", explicit, ""),
		osv("TEST-D", "npm", "@demo/lib", explicit, ""),
		osv("TEST-E", "npm", "@demo/lib", explicit, `,"withdrawn":"2026-01-02T00:00:00Z"`))
	if err := Import(ctx, npm, path, "npm"); err != nil {
		t.Fatal(err)
	}
	py := archive(t, osv("TEST-P", "PyPI", "Test._example", `"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0a1"},{"last_affected":"1.0rc1"}]}]`, ""))
	if err := Import(ctx, py, path, "PyPI"); err != nil {
		t.Fatal(err)
	}
	export := filepath.Join(dir, "copy.db")
	if err := Export(ctx, path, export); err != nil {
		t.Fatal(err)
	}
	if Export(ctx, path, export) == nil {
		t.Fatal("overwrote existing export")
	}
	if err := Import(ctx, export, path, ""); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if db.Verify() != nil || db.Meta.Ecosystems["npm"].Records != 4 || db.Meta.Ecosystems["PyPI"].Snapshot.Hour() != 0 || !db.db.IsReadOnly() {
		t.Fatal(db.Meta)
	}
	for _, tc := range []struct {
		version string
		count   int
	}{
		{"0.0.1", 1}, {"1.0.0", 2}, {"1.1.0-rc.1", 1}, {"1.1.0", 0}, {"1.2.0", 1}, {"1.3.0", 0}, {"1.2.0-alpha", 0},
	} {
		matches, err := db.Lookup(ctx, Package{Ecosystem: "npm", Name: "@Demo/Lib", Version: tc.version})
		if err != nil || len(matches) != tc.count {
			t.Errorf("%s: %v %v", tc.version, matches, err)
			continue
		}
		if tc.version == "1.0.0" && (!slices.Equal(matches[0].IDs, []string{"TEST-A", "TEST-B", "TEST-C"}) || matches[0].Severity != "high" || matches[1].Severity != "unknown" || !slices.Equal(matches[0].Fixes, []string{"1.1.0"}) || len(matches[0].CVEs) != 1) {
			t.Fatal(matches)
		}
	}
	for _, version := range []string{"1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1"} {
		got, err := db.Lookup(ctx, Package{Ecosystem: "PyPI", Name: "TEST-example", Version: version})
		want := slices.Contains([]string{"1.0a1", "1.0b2", "1.0rc1"}, version)
		if err != nil || (len(got) > 0) != want {
			t.Error(version, got, err)
		}
	}
	for _, p := range []Package{{Ecosystem: "Go", Name: "example.org/a", Version: "v1.0.0"}, {Ecosystem: "npm", Name: "lib", Version: "^1.0.0"}, {Ecosystem: "npm", Name: "lib", Version: "1.2"}} {
		if _, err := db.Lookup(ctx, p); err == nil {
			t.Error(p)
		}
	}
}

func TestRollback(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "db")
	valid := osv("SYN-1", "npm", "lib", explicit, "")
	if err := Import(ctx, archive(t, valid), path, "npm"); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{archive(t), archive(t, "{}"), archive(t, valid, valid), archive(t, valid, "{"), archive(t, strings.Replace(valid, "npm", "PyPI", 1)), archive(t, strings.Replace(valid, `"1.7.0"`, `"2.0.0"`, 1))} {
		if err := Import(ctx, bad, path, "npm"); err == nil {
			t.Error("accepted invalid input")
		}
	}
	corrupt := filepath.Join(t.TempDir(), "bad.db")
	for _, pos := range []int{0, len(before) / 2, len(before) - 1} {
		data := bytes.Clone(before)
		data[pos] ^= 0x40
		if err := os.WriteFile(corrupt, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := Import(ctx, corrupt, path, ""); err == nil {
			t.Fatal("accepted corruption")
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("lost good database")
	}
	if err := Import(ctx, archive(t, osv("SYN-2", "npm", "other", explicit, "")), path, "npm"); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if hits, err := db.Lookup(ctx, Package{Ecosystem: "npm", Name: "lib", Version: "1.0.0"}); err != nil || len(hits) > 0 {
		t.Fatal(hits, err)
	}
}

func TestRejectForeignBbolt(t *testing.T) {
	p := filepath.Join(t.TempDir(), "db")
	b, err := bolt.Open(p, 0600, &bolt.Options{PageSize: pageSize})
	if err != nil {
		t.Fatal(err)
	}
	if err = b.Close(); err != nil {
		t.Fatal(err)
	}
	if err = sealFile(p); err != nil {
		t.Fatal(err)
	}
	if s, err := Open(p); err == nil {
		s.Close()
		t.Fatal("accepted alien schema")
	}
}

func TestVerifyMissingIndexEntry(t *testing.T) {
	// Model a faulty producer that seals a database with stale coverage.
	p := filepath.Join(t.TempDir(), "db")
	db, err := bolt.Open(p, 0600, &bolt.Options{PageSize: pageSize})
	if err != nil {
		t.Fatal(err)
	}
	if err = build(t.Context(), db, archive(t, osv("SYN", "npm", "lib", explicit, "")), p+".missing", "npm"); err != nil {
		t.Fatal(err)
	}
	if err = db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte("npm")).Delete([]byte("lib\x00SYN"))
	}); err != nil {
		t.Fatal(err)
	}
	if err = db.Close(); err != nil {
		t.Fatal(err)
	}
	if err = sealFile(p); err != nil {
		t.Fatal(err)
	}
	if err = Import(t.Context(), p, p+".copy", ""); err == nil {
		t.Fatal("accepted incorrect coverage")
	}
}

func TestSystems(t *testing.T) {
	for _, tc := range []struct{ eco, a, b string }{
		{"npm", "2.0.0-beta.2", "2.0.0-beta.10"}, {"PyPI", "1!1.0rc2", "1!1.0"},
		{"crates.io", "1.1.0-beta", "1.1.0"}, {"Go", "v1.2.0-rc.1", "1.2.0"},
		{"Maven", "2.0-rc1", "2.0"}, {"NuGet", "1.0.0-beta", "1.0.0"},
		{"RubyGems", "1.0.pre", "1.0"}, {"Packagist", "1.0.0-beta", "1.0.0"},
	} {
		a, b := parseVersion(tc.eco, tc.a), parseVersion(tc.eco, tc.b)
		if a == nil || b == nil || a.Compare(b) >= 0 {
			t.Error(tc)
		}
	}
	for _, raw := range []string{
		`"ranges":[{"type":"GIT","events":[{"introduced":"0"}]}]`,
		`"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"limit":"1.0.0"}]}]`,
		`"ranges":[{"type":"SEMVER","events":[{"fixed":"1.0.0"}]}]`,
		`"ranges":[{"type":"SEMVER","events":[{"introduced":"2.0.0"},{"fixed":"1.0.0"}]}]`,
	} {
		r, err := decode([]byte(osv("SYN", "npm", "x", raw, "")))
		if err != nil {
			t.Fatal(err)
		}
		if _, hit, gap := r.match("npm", parseVersion("npm", "1.0.0")); hit || !gap {
			t.Error(raw)
		}
	}
}

// Real OSV snapshots contain affected entries with no version data and package
// names outside ecosystem naming rules. Import must index the rest and count
// what it omitted instead of rejecting the whole archive.
func TestImportSkipsUnusableEntries(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "db")
	noVersions := `{"schema_version":"1.7.0","id":"SYN-NOVER","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"faker.js"}}]}`
	badName := osv("SYN-NAME", "npm", "novu/api", explicit, "")
	mixed := `{"schema_version":"1.7.0","id":"SYN-MIXED","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"empty"}},{"package":{"ecosystem":"npm","name":"lib"},"versions":["1.0.0"]}]}`
	noPackage := `{"schema_version":"1.9.2","id":"SYN-NOPKG","modified":"2026-01-01T00:00:00Z","affected":[{"ranges":[{"type":"GIT","repo":"https://example.invalid/x","events":[{"introduced":"0"}]}]},{"package":{"ecosystem":"npm","name":"other"},"versions":["2.0.0"]}]}`
	variant := strings.Replace(osv("SYN-VAR", "npm", "lib", explicit, ""), `"npm"`, `"npm:https://registry.example.invalid"`, 1)
	if err := Import(ctx, archive(t, noVersions, badName, mixed, noPackage, variant), path, "npm"); err != nil {
		t.Fatal(err)
	}
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	m := db.Meta.Ecosystems["npm"]
	if db.Verify() != nil || m.Records != 2 || m.Entries != 2 || m.Skipped != 4 {
		t.Fatal(m)
	}
	if hits, err := db.Lookup(ctx, Package{Ecosystem: "npm", Name: "lib", Version: "1.0.0"}); err != nil || len(hits) != 1 {
		t.Fatal(hits, err)
	}
	// Structural damage and foreign-ecosystem records are still rejected.
	for _, bad := range []string{`{"schema_version":"1.7.0","id":"SYN-X","modified":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":""},"versions":["1.0.0"]}]}`, strings.Replace(osv("SYN-Y", "npm", "lib", explicit, ""), "npm", "PyPI", 1)} {
		if Import(ctx, archive(t, bad), filepath.Join(t.TempDir(), "db"), "npm") == nil {
			t.Error("accepted", bad)
		}
	}
}
