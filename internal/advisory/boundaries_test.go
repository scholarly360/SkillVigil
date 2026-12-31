package advisory

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnorderedIntervals(t *testing.T) {
	for _, tc := range []struct {
		eco, events string
		cases       map[string]string
	}{
		{"npm", `[{"fixed":"1.10.0"},{"introduced":"1.9.0"},{"fixed":"1.2.0"},{"introduced":"0"}]`, map[string]string{
			"1.1.0": "1.2.0", "1.2.0": "", "1.9.0-beta": "", "1.9.0": "1.10.0", "1.10.0": "",
		}},
		{"PyPI", `[{"last_affected":"1.0rc1"},{"introduced":"1.0.dev1"}]`, map[string]string{
			"1.0.dev1": "affected", "1.0rc1": "affected", "1.0rc2": "", "1.0": "",
		}},
	} {
		raw := osv("TEST-1", tc.eco, "lib", `"ranges":[{"type":"ECOSYSTEM","events":`+tc.events+`}]`, "")
		p := filepath.Join(t.TempDir(), "osv.db")
		if err := Import(t.Context(), archive(t, raw), p, tc.eco); err != nil {
			t.Fatal(err)
		}
		db, err := Open(p)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { db.Close() })
		for v, want := range tc.cases {
			got, err := db.Lookup(t.Context(), Package{Ecosystem: tc.eco, Name: "lib", Version: v})
			if err != nil || len(got) > 1 || (len(got) == 0) != (want == "") {
				t.Errorf("%s %s %v %v", tc.eco, v, got, err)
				continue
			}
			if want != "" && want != "affected" && strings.Join(got[0].Fixes, ",") != want {
				t.Error(v, got)
			}
		}
	}
}

func TestAmbiguousImportPreservesCache(t *testing.T) {
	p := filepath.Join(t.TempDir(), "osv.db")
	raw := osv("TEST-1", "npm", "lib", explicit, "")
	if err := Import(t.Context(), archive(t, raw), p, "npm"); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(raw, `"id":`, `"id":"OTHER","id":`, 1),
		strings.Replace(raw, `"versions":`, `"versions":["0.1.0"],"versions":`, 1),
		strings.Replace(raw, `"name":`, `"na\u006de":"other","name":`, 1),
	} {
		if Import(t.Context(), archive(t, bad), p, "npm") == nil {
			t.Fatal("accepted ambiguous OSV JSON")
		}
		after, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("database changed", err)
		}
	}
}
