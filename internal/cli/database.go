package cli

import (
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/scholarly360/SkillVigil/internal/advisory"
)

type databaseFlags struct {
	file, config string
}

func (d *databaseFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&d.file, "db", "", "read-only database")
	fs.StringVar(&d.config, "config", "", "trusted JSON configuration")
}

func (d databaseFlags) resolve(target string) (string, bool, error) {
	bad := errors.New("invalid trusted database configuration")
	if d.file != "" {
		return d.file, true, nil
	}
	if env := os.Getenv("SKILLVIGIL_DB_PATH"); env != "" {
		return env, true, nil
	}
	if d.config != "" {
		cfg, err := canonical(d.config)
		if err != nil {
			return "", true, bad
		}
		if target != "" {
			root, err := canonical(target)
			if err != nil {
				return "", true, bad
			}
			rel, err := filepath.Rel(root, cfg)
			if err == nil && filepath.IsLocal(rel) {
				return "", true, bad
			}
		}
		st, err := os.Stat(cfg)
		if err != nil || !st.Mode().IsRegular() || st.Size() > 65536 {
			return "", true, bad
		}
		f, err := os.Open(cfg)
		if err != nil {
			return "", true, bad
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, 65537))
		var c struct {
			DB string `json:"db_path"`
		}
		if err != nil || len(raw) > 65536 || jsonv2.Unmarshal(raw, &c, jsonv2.RejectUnknownMembers(true)) != nil || c.DB == "" {
			return "", true, bad
		}
		if !filepath.IsAbs(c.DB) {
			c.DB = filepath.Join(filepath.Dir(cfg), c.DB)
		}
		return c.DB, true, nil
	}
	p, err := advisory.DefaultPath()
	return p, false, err
}

func positionals(fs *flag.FlagSet, args []string) ([]string, error) {
	var paths []string
	for len(args) > 0 {
		if args[0] == "--" {
			paths = append(paths, args[1:]...)
			break
		}
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		args = fs.Args()
		if len(args) > 0 {
			paths = append(paths, args[0])
			args = args[1:]
		}
	}
	var invalid bool
	fs.Visit(func(f *flag.Flag) {
		if (f.Name == "db" || f.Name == "config" || f.Name == "ecosystem") && f.Value.String() == "" {
			invalid = true
		}
	})
	if invalid {
		return nil, errors.New("empty path or ecosystem")
	}
	return paths, nil
}

func (app application) database(ctx context.Context, args []string, out, diag io.Writer) error {
	usageErr := errors.New("invalid db arguments, see skillvigil help")
	if len(args) == 0 {
		return usageErr
	}
	cmd := args[0]
	var d databaseFlags
	fs := flag.NewFlagSet("db", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	d.register(fs)
	eco := fs.String("ecosystem", "", "OSV ZIP ecosystem")
	format := fs.String("format", "text", "text or json")
	paths, err := positionals(fs, args[1:])
	if err != nil || *format != "text" && *format != "json" || cmd != "import" && *eco != "" {
		return usageErr
	}
	p, override, err := d.resolve("")
	if err != nil {
		return err
	}
	switch cmd {
	case "update":
		if len(paths) != 0 || override {
			return errors.New("db update requires the managed database and no path arguments")
		}
		if err := app.updates.Update(ctx, p, true, diag); err != nil {
			return err
		}
	case "import":
		if len(paths) != 1 {
			return usageErr
		}
		if override {
			return errors.New("database overrides are read-only, clear the override before importing")
		}
		if err := advisory.Import(ctx, paths[0], p, *eco); err != nil {
			return errors.New("import failed, check archive, ecosystem and database integrity")
		}
	case "export":
		if len(paths) != 1 {
			return usageErr
		}
		if err := advisory.Export(ctx, p, paths[0]); err != nil {
			return errors.New("export failed, verify database and choose a new destination")
		}
		p = paths[0]
	case "status", "verify":
		if len(paths) != 0 {
			return usageErr
		}
	default:
		return usageErr
	}
	db, err := advisory.Open(p)
	if err != nil {
		if cmd == "status" && !override && os.IsNotExist(err) {
			return describe(out, *format, p, advisory.Metadata{Status: "missing"})
		}
		return errors.New("database missing, invalid or unreadable")
	}
	defer db.Close()
	if cmd == "verify" || override {
		if db.Verify() != nil {
			return errors.New("database integrity check failed")
		}
	}
	if cmd == "verify" {
		db.Meta.Status = "verified"
	}
	app.age(db.Meta, diag)
	return describe(out, *format, p, db.Meta)
}

func (app application) age(m advisory.Metadata, diag io.Writer) {
	now := app.now()
	for _, eco := range slices.Sorted(maps.Keys(m.Ecosystems)) {
		s := m.Ecosystems[eco]
		age := max(time.Duration(0), now.Sub(s.Snapshot))
		s.AgeDays = int(age / (24 * time.Hour))
		s.Stale = age > 7*24*time.Hour
		m.Ecosystems[eco] = s
		if s.Stale {
			fmt.Fprintf(diag, "warning: %s advisory snapshot is older than seven days (%d days). Check for a newer database.\n", eco, s.AgeDays)
		}
	}
}

func describe(w io.Writer, format, p string, m advisory.Metadata) error {
	if format == "json" {
		return json.NewEncoder(w).Encode(struct {
			Path string `json:"path"`
			advisory.Metadata
		}{p, m})
	}
	_, err := fmt.Fprintf(w, "Database %q: %s\n", p, m.Status)
	if err != nil {
		return err
	}
	return snapshots(w, m)
}

func snapshots(w io.Writer, m advisory.Metadata) error {
	if m.Schema == 0 {
		return nil
	}
	if _, err := fmt.Fprintf(w, "Schema %d | SHA-256 %s\n", m.Schema, m.Digest); err != nil {
		return err
	}
	for _, eco := range slices.Sorted(maps.Keys(m.Ecosystems)) {
		s := m.Ecosystems[eco]
		if _, err := fmt.Fprintf(w, "%s | %d advisories | %s | latest modified %s | age %d days | imported %s | SHA-256 %s\n", eco, s.Records, s.Source, s.Snapshot.Format("2006-01-02T15:04:05Z"), s.AgeDays, s.Imported.Format("2006-01-02T15:04:05Z"), s.Digest); err != nil {
			return err
		}
		if s.Skipped > 0 {
			if _, err := fmt.Fprintf(w, "  %d affected entries not indexed (no version data, unusable package name or ecosystem variant)\n", s.Skipped); err != nil {
				return err
			}
		}
	}
	return nil
}
