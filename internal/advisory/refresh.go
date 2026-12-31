package advisory

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Keep the lock file in place. The OS releases the lock when the handle
// closes, including after a crash. Deleting it would race waiting writers.
func writer(ctx context.Context, dest string) (*os.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(dest+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	for {
		ok, err := tryLock(f)
		if err != nil {
			f.Close()
			return nil, err
		}
		if ok {
			return f, nil
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func Ecosystems() []string {
	return []string{"npm", "PyPI", "Go", "crates.io", "Maven", "NuGet", "RubyGems", "Packagist"}
}

func SnapshotURL(eco string) string {
	return "https://osv-vulnerabilities.storage.googleapis.com/" + eco + "/all.zip"
}

// Fetch writes one bounded archive. Retry attempts must reset the file.
type Fetch func(context.Context, string, *os.File) error

// Refresh serializes all writers and publishes only a fully verified image.
// The under-lock existence check makes concurrent callers share bootstrap.
func Refresh(ctx context.Context, dest string, force bool, fetch Fetch) error {
	lock, err := writer(ctx, dest)
	if err != nil {
		return err
	}
	defer lock.Close()
	if !force {
		if _, err := os.Lstat(dest); err == nil {
			db, err := Open(dest)
			if err != nil {
				return err
			}
			return db.Close()
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return stage(ctx, dest, true, func(tmp string) error {
		db, err := bolt.Open(tmp, 0600, &bolt.Options{PageSize: pageSize})
		if err != nil {
			return err
		}
		defer func() {
			if db != nil {
				db.Close()
			}
		}()
		coverage := map[string]Snapshot{}
		for _, eco := range Ecosystems() {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			m, err := loadSnapshot(ctx, db, tmp+".zip", eco, fetch)
			if err != nil {
				return fmt.Errorf("%s snapshot: %w", eco, err)
			}
			coverage[eco] = m
		}
		if err = writeMetadata(db, coverage); err != nil {
			return err
		}
		err = db.Close()
		db = nil
		if err != nil {
			return err
		}
		return sealFile(tmp)
	})
}

func loadSnapshot(ctx context.Context, db *bolt.DB, path, eco string, fetch Fetch) (Snapshot, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return Snapshot{}, err
	}
	defer os.Remove(path)
	err = fetch(ctx, eco, f)
	closeErr := f.Close()
	if err != nil {
		return Snapshot{}, err
	}
	if closeErr != nil {
		return Snapshot{}, closeErr
	}
	m, err := ingest(ctx, db, path, eco)
	if err != nil {
		return Snapshot{}, errors.New("archive validation or indexing failed")
	}
	m.Source = SnapshotURL(eco)
	return m, nil
}
