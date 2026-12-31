package discovery

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

type Limits struct {
	Depth, Entries        int
	FileBytes, TotalBytes int64
}

func Defaults() Limits { return Limits{30, 50000, 10 << 20, 500 << 20} }

type Issue struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

type File struct {
	Path, Skill string
	info        os.FileInfo
}

type Inventory struct {
	Files                   []File
	Skills                  []string
	Exclusions, Errors      []Issue
	Entries, Links, Special int
	Bytes                   int64
}

func Open(path string) (*os.Root, error) {
	if path == "" {
		return nil, errors.New("missing directory")
	}
	path = filepath.Clean(path)
	info, err := os.Lstat(path)
	if err != nil || linked(info) || !info.IsDir() {
		return nil, errors.New("expected accessible unlinked directory")
	}
	r, err := os.OpenRoot(path)
	if err != nil {
		return nil, errors.New("cannot open directory")
	}
	current, err := r.Stat(".")
	if err != nil || !os.SameFile(info, current) {
		r.Close()
		return nil, errors.New("directory changed")
	}
	return r, nil
}

func Walk(ctx context.Context, r *os.Root, l Limits) Inventory {
	v := Inventory{Skills: []string{}, Exclusions: []Issue{}, Errors: []Issue{}}
	owners := map[string]bool{}
	var visit func(string, int)
	stopped := false
	visit = func(dir string, depth int) {
		d, err := openChecked(r, dir, nil)
		if err != nil {
			v.Errors = append(v.Errors, Issue{dir, "cannot open directory"})
			return
		}
		// Reject the entire listing on overflow, so filesystem order never
		// selects which entries fit the remaining budget.
		remaining := l.Entries - v.Entries
		names, err := d.Readdirnames(remaining + 1)
		d.Close()
		if err != nil && err != io.EOF {
			v.Errors = append(v.Errors, Issue{dir, "cannot list directory"})
			return
		}
		if len(names) > remaining {
			v.Errors = append(v.Errors, Issue{dir, "entry limit exceeded, traversal stopped"})
			stopped = true
			return
		}
		v.Entries += len(names)
		slices.Sort(names)
		for _, name := range names {
			if stopped || ctx.Err() != nil {
				return
			}
			p := filepath.ToSlash(filepath.Join(dir, name))
			if !utf8.ValidString(name) {
				v.Errors = append(v.Errors, Issue{dir, "invalid filename encoding"})
				continue
			}
			if strings.EqualFold(name, ".git") {
				v.Exclusions = append(v.Exclusions, Issue{p, "git metadata"})
				continue
			}
			info, err := r.Lstat(p)
			switch {
			case err != nil:
				v.Errors = append(v.Errors, Issue{p, "cannot inspect entry"})
			case linked(info):
				v.Links++
				v.Exclusions = append(v.Exclusions, Issue{p, "link or reparse point"})
			case info.IsDir():
				if depth >= l.Depth {
					v.Errors = append(v.Errors, Issue{p, "depth limit exceeded"})
					continue
				}
				visit(p, depth+1)
			case !info.Mode().IsRegular():
				v.Special++
				v.Exclusions = append(v.Exclusions, Issue{p, "special file"})
			default:
				if name == "SKILL.md" {
					owners[dir] = true
					v.Skills = append(v.Skills, dir)
				}
				if info.Size() < 0 || info.Size() > l.FileBytes {
					v.Errors = append(v.Errors, Issue{p, "file size limit exceeded"})
					continue
				}
				if info.Size() > l.TotalBytes-v.Bytes {
					v.Errors = append(v.Errors, Issue{p, "total byte limit exceeded"})
					continue
				}
				v.Bytes += info.Size()
				v.Files = append(v.Files, File{p, "", info})
			}
		}
	}
	visit(".", 0)
	slices.Sort(v.Skills)
	for i, f := range v.Files {
		for dir := filepath.ToSlash(filepath.Dir(f.Path)); ; dir = filepath.ToSlash(filepath.Dir(dir)) {
			if owners[dir] {
				v.Files[i].Skill = dir
				break
			}
			if dir == "." {
				break
			}
		}
	}
	return v
}

// Root confines resolution but allows in-tree links. Check every component
// and compare the opened handle with the inventoried identity before reading.
func openChecked(r *os.Root, p string, expected os.FileInfo) (*os.File, error) {
	invalid := errors.New("unsafe or changed entry")
	for part := p; ; part = filepath.Dir(part) {
		info, err := r.Lstat(part)
		if err != nil || linked(info) {
			return nil, invalid
		}
		if part == p && expected != nil {
			if !os.SameFile(info, expected) || !info.Mode().IsRegular() {
				return nil, invalid
			}
		} else if !info.IsDir() {
			return nil, invalid
		}
		if part == p && expected == nil {
			expected = info
		}
		if part == "." {
			break
		}
	}
	f, err := r.OpenFile(p, readFlags, 0)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !os.SameFile(info, expected) || linked(info) || info.Size() != expected.Size() {
		f.Close()
		return nil, invalid
	}
	return f, nil
}

var ErrHardLink = errors.New("multiple hard links")

func (file File) Read(r *os.Root) ([]byte, error) {
	f, err := openChecked(r, file.Path, file.info)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	multiple, err := multipleLinks(f)
	if err != nil {
		return nil, err
	}
	if multiple {
		return nil, ErrHardLink
	}
	data := make([]byte, file.info.Size())
	if _, err = io.ReadFull(f, data); err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || info.Size() != file.info.Size() || !info.ModTime().Equal(file.info.ModTime()) {
		return nil, errors.New("file changed")
	}
	return data, nil
}
