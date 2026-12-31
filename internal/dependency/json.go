package dependency

import (
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// Walk selected objects in source order. InputOffset lets us preserve
// locations even for minified lockfiles or repeated version strings.
type reader struct {
	*json.Decoder
	src               string
	offset, line, col int
}

func (r *reader) position() (int, int) {
	end := int(r.InputOffset())
	for end < len(r.src) && strings.ContainsRune(" \t\r\n,:", rune(r.src[end])) {
		end++
	}
	segment := r.src[r.offset:end]
	r.line += strings.Count(segment, "\n")
	if i := strings.LastIndexByte(segment, '\n'); i >= 0 {
		r.col = 1
		segment = segment[i+1:]
	}
	r.col += utf8.RuneCountInString(segment)
	r.offset = end
	return r.line, r.col
}

func (r *reader) object(visit func(string) bool) bool {
	t, err := r.Token()
	if err != nil || t != json.Delim('{') {
		return false
	}
	seen := map[string]bool{}
	for r.More() {
		tok, err := r.Token()
		key, ok := tok.(string)
		if err != nil || !ok || seen[key] || len(seen) >= 100000 {
			return false
		}
		seen[key] = true
		if !visit(key) {
			return false
		}
	}
	t, err = r.Token()
	return err == nil && t == json.Delim('}')
}

func (r *reader) skip() bool { var raw json.RawMessage; return r.Decode(&raw) == nil }

func (inv *Inventory) json(file, src string) bool {
	r := reader{Decoder: json.NewDecoder(strings.NewReader(src)), src: src, line: 1, col: 1}
	var version int
	packages := false
	ok := r.object(func(key string) bool {
		switch file {
		case "composer.lock":
			if key != "packages" && key != "packages-dev" {
				return r.skip()
			}
			t, err := r.Token()
			if err != nil || t != json.Delim('[') {
				return false
			}
			if key == "packages" {
				packages = true
			}
			for r.More() {
				if !inv.entry(&r, "Packagist", "") {
					return false
				}
			}
			t, err = r.Token()
			return err == nil && t == json.Delim(']')
		case "package.json":
			switch key {
			case "dependencies", "devDependencies", "optionalDependencies", "peerDependencies":
				return r.object(func(name string) bool {
					line, col := r.position()
					var v string
					if r.Decode(&v) != nil {
						return false
					}
					if alias, ok := strings.CutPrefix(v, "npm:"); ok {
						i := strings.LastIndexByte(alias, '@')
						if i <= 0 {
							inv.Gap = "unresolved npm alias"
							return true
						}
						name, v = alias[:i], alias[i+1:]
					}
					inv.add("npm", name, v, "declared", line, col)
					return true
				})
			}
		default:
			if key == "lockfileVersion" {
				return r.Decode(&version) == nil
			}
			if key == "packages" {
				packages = true
				return r.object(func(p string) bool {
					if p == "" {
						return r.skip()
					}
					_, name, ok := strings.Cut(p, "node_modules/")
					if !ok {
						inv.Gap = "unresolved local npm workspace"
						return r.skip()
					}
					if i := strings.LastIndex(name, "node_modules/"); i >= 0 {
						name = name[i+len("node_modules/"):]
					}
					return inv.entry(&r, "npm", name)
				})
			}
		}
		return r.skip()
	})
	if !ok {
		return false
	}
	if _, err := r.Token(); !errors.Is(err, io.EOF) {
		return false
	}
	if file == "package.json" {
		return true
	}
	if file == "composer.lock" {
		return packages
	}
	if !packages || version != 2 && version != 3 {
		inv.Pins = nil
		return false
	}
	return true
}

func (inv *Inventory) entry(r *reader, eco, name string) bool {
	var v string
	var link bool
	var line, col int
	ok := r.object(func(field string) bool {
		switch field {
		case "name":
			return r.Decode(&name) == nil
		case "version":
			line, col = r.position()
			return r.Decode(&v) == nil
		case "link":
			return r.Decode(&link) == nil
		}
		return r.skip()
	})
	if !ok {
		return false
	}
	if link || v == "" {
		inv.Gap = "unresolved package in lockfile"
		return true
	}
	inv.add(eco, name, v, "resolved", line, col)
	return true
}
