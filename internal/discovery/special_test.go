//go:build unix

package discovery

import (
	"path/filepath"
	"syscall"
	"testing"
)

func TestFIFO(t *testing.T) {
	dir, r := tree(t)
	if err := syscall.Mkfifo(filepath.Join(dir, "fifo"), 0600); err != nil {
		t.Fatal(err)
	}
	v := Walk(t.Context(), r, Defaults())
	if len(v.Files) != 0 || v.Special != 1 {
		t.Fatal(v)
	}
}
