package discovery

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"
	"testing"
)

func tree(t *testing.T, names ...string) (string, *os.Root) {
	t.Helper()
	dir := t.TempDir()
	for _, n := range names {
		p := filepath.Join(dir, n)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("ok"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	r, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return dir, r
}

func TestInventory(t *testing.T) {
	_, r := tree(t, ".git/config", ".hidden/shared", "a/SKILL.md", "a/b/SKILL.md", "a/b/c/x", "a/.nested/y")
	inv := Walk(t.Context(), r, Defaults())
	if !slices.Equal(inv.Skills, []string{"a", "a/b"}) || len(inv.Files) != 5 || len(inv.Exclusions) != 1 {
		t.Fatal(inv)
	}
	for _, f := range inv.Files {
		want := map[string]string{"a/SKILL.md": "a", "a/b/SKILL.md": "a/b", "a/b/c/x": "a/b", "a/.nested/y": "a"}
		if want[f.Path] != f.Skill {
			t.Error(f)
		}
		if b, err := f.Read(r); err != nil || string(b) != "ok" {
			t.Error(f, err)
		}
	}
}

func TestLimitsAndGrowth(t *testing.T) {
	dir, r := tree(t, "a", "b/c")
	for _, tc := range []struct {
		limits        Limits
		files, issues int
	}{
		{Limits{1, 3, 2, 4}, 2, 0},
		{Limits{0, 3, 2, 4}, 1, 1},
		{Limits{1, 2, 2, 4}, 1, 1},
		{Limits{1, 3, 1, 4}, 0, 2},
		{Limits{1, 3, 2, 3}, 1, 1},
	} {
		v := Walk(t.Context(), r, tc.limits)
		if len(v.Files) != tc.files || len(v.Errors) != tc.issues {
			t.Error(tc, v)
		}
	}
	v := Walk(t.Context(), r, Defaults())
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("longer"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Files[0].Read(r); err == nil {
		t.Fatal("accepted grown file")
	}
}

func TestLinks(t *testing.T) {
	dir, r := tree(t, "a")
	outside := t.TempDir()
	for _, pair := range [][2]string{{"a", "local"}, {outside, "external"}} {
		if err := os.Symlink(pair[0], filepath.Join(dir, pair[1])); err != nil {
			const privilegeNotHeld = syscall.Errno(1314)
			if runtime.GOOS == "windows" && errors.Is(err, privilegeNotHeld) {
				t.Skip(err)
			}
			t.Fatal(err)
		}
	}
	v := Walk(t.Context(), r, Defaults())
	if len(v.Files) != 1 || v.Links != 2 {
		t.Fatal(v)
	}
	if root, err := Open(filepath.Join(dir, "external")); err == nil {
		root.Close()
		t.Fatal("accepted linked root")
	}
}
