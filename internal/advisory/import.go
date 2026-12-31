package advisory

import (
	"archive/zip"
	"context"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Import replaces only the selected ecosystem for a ZIP. A portable
// SkillVigil image instead replaces the complete managed database.
func Import(ctx context.Context, src, dest, eco string) error {
	lock, err := writer(ctx, dest)
	if err != nil {
		return err
	}
	defer lock.Close()
	if eco == "" {
		return copyImage(ctx, src, dest, true)
	}
	if system(eco) == 0 {
		return errors.New("unsupported OSV ecosystem")
	}
	return stage(ctx, dest, true, func(tmp string) error {
		db, err := bolt.Open(tmp, 0600, &bolt.Options{PageSize: pageSize})
		if err != nil {
			return err
		}
		err = build(ctx, db, src, dest, eco)
		closeErr := db.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		return sealFile(tmp)
	})
}

func Export(ctx context.Context, src, dest string) error { return copyImage(ctx, src, dest, false) }

func copyImage(ctx context.Context, src, dest string, replace bool) error {
	return stage(ctx, dest, replace, func(tmp string) error {
		info, err := os.Lstat(src)
		if err != nil || !info.Mode().IsRegular() {
			return invalid
		}
		in, err := os.Open(src)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(tmp, os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		defer out.Close()
		if _, err = io.CopyN(out, in, info.Size()); err != nil {
			return err
		}
		return out.Sync()
	})
}

func stage(ctx context.Context, dest string, replace bool, write func(string) error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, "osv.db.tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Close(); err != nil {
		return err
	}
	if err = write(tmp); err != nil {
		return err
	}
	check, err := Open(tmp)
	if err != nil {
		return err
	}
	err = check.Verify()
	closeErr := check.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !replace {
		return os.Link(tmp, dest)
	}
	return os.Rename(tmp, dest)
}

func build(ctx context.Context, db *bolt.DB, src, dest, eco string) error {
	old, err := Open(dest)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	coverage := map[string]Snapshot{}
	if old != nil {
		defer old.Close()
		if err = old.Verify(); err != nil {
			return err
		}
		for name, m := range old.Meta.Ecosystems {
			if name == eco {
				continue
			}
			coverage[name] = m
			err = old.db.View(func(from *bolt.Tx) error {
				return db.Update(func(to *bolt.Tx) error {
					b, err := to.CreateBucket([]byte(name))
					if err != nil {
						return err
					}
					return from.Bucket([]byte(name)).ForEach(func(k, v []byte) error {
						if ctx.Err() != nil {
							return ctx.Err()
						}
						return b.Put(k, v)
					})
				})
			})
			if err != nil {
				return err
			}
		}
	}
	m, err := ingest(ctx, db, src, eco)
	if err != nil {
		return err
	}
	coverage[eco] = m
	return writeMetadata(db, coverage)
}

func writeMetadata(db *bolt.DB, coverage map[string]Snapshot) error {
	return db.Update(func(tx *bolt.Tx) error {
		meta, err := tx.CreateBucket([]byte(metaBucket))
		if err != nil {
			return err
		}
		if err = meta.Put([]byte("schema"), []byte("1")); err != nil {
			return err
		}
		data, err := json.Marshal(coverage)
		if err != nil {
			return err
		}
		return meta.Put([]byte("coverage"), data)
	})
}

const maxRecord = 8 << 20

func ingest(ctx context.Context, db *bolt.DB, src, eco string) (Snapshot, error) {
	m := Snapshot{Source: "local OSV ZIP", Imported: time.Now().UTC()}
	st, err := os.Lstat(src)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 1<<30 {
		return m, invalid
	}
	f, err := os.Open(src)
	if err != nil {
		return m, err
	}
	defer f.Close()
	sum, err := checksum(f, st.Size())
	if err != nil {
		return m, err
	}
	m.Digest = hex.EncodeToString(sum)
	z, err := zip.NewReader(f, st.Size())
	if err != nil || len(z.File) > 250000 {
		return m, invalid
	}
	seen := map[string]bool{}
	remaining := int64(2 << 30)
	// Bound retained bbolt values as well as ZIP expansion. A single OSV
	// record can repeat its alias list across many package index entries.
	indexBudget := int64(3 << 30)
	for next := 0; next < len(z.File); {
		err = db.Update(func(tx *bolt.Tx) error {
			b, err := tx.CreateBucketIfNotExists([]byte(eco))
			if err != nil {
				return err
			}
			batchBytes := 0
			for end := min(next+512, len(z.File)); next < end && batchBytes < 32<<20; {
				file := z.File[next]
				next++
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if file.FileInfo().IsDir() {
					continue
				}
				if !file.Mode().IsRegular() || !strings.HasSuffix(strings.ToLower(file.Name), ".json") || file.UncompressedSize64 > maxRecord {
					return invalid
				}
				reader, err := file.Open()
				if err != nil {
					return invalid
				}
				raw, err := io.ReadAll(io.LimitReader(reader, maxRecord+1))
				reader.Close()
				remaining -= int64(len(raw))
				if err != nil || len(raw) > maxRecord || remaining < 0 || !jsontext.Value(raw).IsValid() {
					return invalid
				}
				r, err := decode(raw)
				if err != nil || seen[r.ID] {
					return invalid
				}
				seen[r.ID] = true
				if r.Modified.After(m.Snapshot) {
					m.Snapshot = r.Modified.UTC()
				}
				if r.Withdrawn != nil {
					continue
				}
				groups := map[string][]affected{}
				skipped := 0
				for _, a := range r.Affected {
					if strings.HasPrefix(a.Package.Ecosystem, eco+":") {
						// OSV ecosystem variant such as "Packagist:https://packages.drupal.org/8".
						// Its repository and versions differ from the base ecosystem.
						skipped++
						continue
					}
					if a.Package.Ecosystem != eco {
						continue
					}
					// Upstream data contains entries that no lockfile can query: no
					// version data, or names outside the ecosystem's naming rules.
					// Count them so status output does not hide the gap.
					name := Normalize(eco, a.Package.Name)
					if name == "" || len(a.Versions)+len(a.Ranges) == 0 {
						skipped++
						continue
					}
					groups[name] = append(groups[name], a)
				}
				m.Skipped += skipped
				if len(groups) == 0 {
					if skipped > 0 {
						continue
					}
					return errors.New("advisory does not cover selected ecosystem")
				}
				for name, entries := range groups {
					r.Affected = entries
					data, err := json.Marshal(r)
					if err != nil {
						return err
					}
					batchBytes += len(data)
					indexBudget -= int64(len(data))
					if batchBytes > 64<<20 || indexBudget < 0 {
						return errors.New("expanded index limit exceeded")
					}
					if err = b.Put([]byte(name+"\x00"+r.ID), data); err != nil {
						return err
					}
					m.Entries++
				}
				m.Records++
			}
			return nil
		})
		if err != nil {
			return m, err
		}
	}
	if m.Records == 0 {
		return m, invalid
	}
	return m, nil
}
