package advisory

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

const schema = 1
const metaBucket = "skillvigil"
const pageSize = 4096
const seal = "SkillVigil-1\n"

type Snapshot struct {
	AgeDays  int       `json:"age_days"`
	Stale    bool      `json:"stale"`
	Source   string    `json:"source"`
	Snapshot time.Time `json:"snapshot_utc"`
	Imported time.Time `json:"imported_utc"`
	Digest   string    `json:"sha256"`
	Records  int       `json:"advisories"`
	Entries  int       `json:"index_entries"`
	// Skipped counts affected entries omitted from the index because they had
	// no version data or an unusable package name. Zero is omitted for
	// compatibility with existing schema 1 images.
	Skipped int `json:"skipped_entries,omitempty"`
}

func (m Snapshot) valid(eco string) bool {
	sum, err := hex.DecodeString(m.Digest)
	return err == nil && len(sum) == sha256.Size && (m.Source == "local OSV ZIP" || m.Source == SnapshotURL(eco)) &&
		!m.Imported.IsZero() && !m.Snapshot.IsZero() &&
		m.Snapshot.Location() == time.UTC && m.Imported.Location() == time.UTC &&
		m.Entries >= m.Records && m.Records > 0
}

type Metadata struct {
	Status     string              `json:"status"`
	Schema     int                 `json:"schema,omitempty"`
	Digest     string              `json:"sha256,omitempty"`
	Ecosystems map[string]Snapshot `json:"ecosystems,omitempty"`
}

type Store struct {
	db   *bolt.DB
	Meta Metadata
}

func DefaultPath() (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", errors.New("cannot resolve user cache directory")
	}
	return filepath.Join(dir, "skillvigil", "db", "osv.db"), nil
}

// Seal the immutable bbolt image. Validate the whole image before mapping
// pages, including unused space. This is corruption detection, not a signature.
func checksum(f *os.File, n int64) ([]byte, error) {
	h := sha256.New()
	if _, err := io.CopyN(h, f, n); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func sealFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	sum, err := checksum(f, st.Size())
	if err != nil {
		return err
	}
	if _, err = f.Write(append([]byte(seal), sum...)); err != nil {
		return err
	}
	return f.Sync()
}

func Open(path string) (*Store, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, invalid
	}
	s := &Store{Meta: Metadata{Status: "ready", Schema: schema, Ecosystems: map[string]Snapshot{}}}
	opts := &bolt.Options{ReadOnly: true, Timeout: time.Second}
	opts.OpenFile = func(name string, _ int, _ os.FileMode) (*os.File, error) {
		f, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		current, err := f.Stat()
		if err != nil || !os.SameFile(st, current) || current.Size() != st.Size() {
			f.Close()
			return nil, invalid
		}
		size := st.Size() - int64(len(seal)+sha256.Size)
		if size < 4*pageSize || size%pageSize != 0 {
			f.Close()
			return nil, invalid
		}
		sum, err := checksum(f, size)
		trailer := make([]byte, len(seal)+sha256.Size)
		_, readErr := io.ReadFull(f, trailer)
		if err != nil || readErr != nil || !bytes.Equal(trailer, append([]byte(seal), sum...)) {
			f.Close()
			return nil, invalid
		}
		s.Meta.Digest = hex.EncodeToString(sum)
		if _, err = f.Seek(0, io.SeekStart); err != nil {
			f.Close()
			return nil, invalid
		}
		return f, nil
	}
	s.db, err = bolt.Open(path, 0400, opts)
	if err != nil {
		return nil, invalid
	}
	if err = s.db.View(func(tx *bolt.Tx) error {
		meta := tx.Bucket([]byte(metaBucket))
		if meta == nil || string(meta.Get([]byte("schema"))) != "1" {
			return invalid
		}
		if err := json.Unmarshal(meta.Get([]byte("coverage")), &s.Meta.Ecosystems); err != nil || len(s.Meta.Ecosystems) == 0 {
			return invalid
		}
		for eco, m := range s.Meta.Ecosystems {
			if !m.valid(eco) || system(eco) == 0 || tx.Bucket([]byte(eco)) == nil {
				return invalid
			}
		}
		return nil
	}); err != nil {
		s.Close()
		return nil, invalid
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) Verify() error {
	return s.db.View(func(tx *bolt.Tx) error {
		var bad bool
		for range tx.Check() {
			bad = true
		}
		if bad {
			return invalid
		}
		return tx.ForEach(func(k []byte, b *bolt.Bucket) error {
			eco := string(k)
			if eco == metaBucket {
				return nil
			}
			m, ok := s.Meta.Ecosystems[eco]
			if !ok {
				return invalid
			}
			ids := map[string]bool{}
			count := 0
			err := b.ForEach(func(key, value []byte) error {
				name, id, ok := strings.Cut(string(key), "\x00")
				r, err := decode(value)
				if err != nil || !ok || name == "" || id != r.ID || r.Withdrawn != nil || r.Modified.After(m.Snapshot) {
					return invalid
				}
				for _, a := range r.Affected {
					if a.Package.Ecosystem != eco || Normalize(eco, a.Package.Name) != name {
						return invalid
					}
				}
				ids[id] = true
				count++
				return nil
			})
			if err != nil || count != m.Entries || len(ids) != m.Records {
				return invalid
			}
			return nil
		})
	})
}

func (s *Store) Lookup(ctx context.Context, p Package) ([]Match, error) {
	name := Normalize(p.Ecosystem, p.Name)
	v := parseVersion(p.Ecosystem, p.Version)
	if v == nil || name == "" {
		return nil, errors.New("invalid package name or unresolved version")
	}
	if _, ok := s.Meta.Ecosystems[p.Ecosystem]; !ok {
		return nil, errors.New("database lacks " + p.Ecosystem + " coverage")
	}
	var matches []Match
	gap := false
	err := s.db.View(func(tx *bolt.Tx) error {
		c := tx.Bucket([]byte(p.Ecosystem)).Cursor()
		prefix := []byte(name + "\x00")
		for k, value := c.Seek(prefix); bytes.HasPrefix(k, prefix); k, value = c.Next() {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			r, err := decode(value)
			if err != nil || r.Withdrawn != nil {
				return invalid
			}
			m, hit, bad := r.match(p.Ecosystem, v)
			gap = gap || bad
			if hit {
				matches = append(matches, m)
			}
		}
		return nil
	})
	if err != nil {
		return nil, errors.New("advisory lookup failed")
	}
	if gap {
		err = errors.New("unsupported advisory range or version")
	}
	return merge(matches), err
}
