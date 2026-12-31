package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/scholarly360/SkillVigil/internal/advisory"
	"github.com/scholarly360/SkillVigil/internal/checks"
	"github.com/scholarly360/SkillVigil/internal/discovery"
	"github.com/scholarly360/SkillVigil/internal/engine"
	"github.com/scholarly360/SkillVigil/internal/updater"
)

const usage = `SkillVigil - offline skill inspection
  skillvigil help | version | rules list
  skillvigil scan PATH [--offline] [--skip-cve] [--format text|json]
                       [--fail-on low|medium|high|critical] [--workers N]
                       [--db FILE] [--config FILE] [--update-db]
  skillvigil db update [--format text|json]
  skillvigil db status | verify [--db FILE] [--format text|json]
  skillvigil db import FILE [--ecosystem NAME]
  skillvigil db export FILE [--db FILE]
Defaults: text, high, 4 workers (1-16). Analysis is offline.
First use downloads OSV snapshots when the default cache is missing.
Use --offline to prevent downloads or --skip-cve to skip package checks.
Exit: 0 below threshold, 1 threshold met, 2 usage/setup, 3 incomplete.
`

func Run(ctx context.Context, args []string, out, diag io.Writer) int {
	return application{now: time.Now}.run(ctx, args, out, diag)
}

type application struct {
	updates updater.Service
	now     func() time.Time
}

func (app application) run(ctx context.Context, args []string, out, diag io.Writer) int {
	fail := func(msg string) int { fmt.Fprintln(diag, "skillvigil:", msg); return 2 }
	if len(args) == 0 || len(args) == 1 && slices.Contains([]string{"help", "--help", "-h"}, args[0]) || slices.Equal(args, []string{"scan", "--help"}) {
		fmt.Fprint(out, usage)
		return 0
	}
	if len(args) == 1 && (args[0] == "version" || args[0] == "--version") {
		fmt.Fprintln(out, "skillvigil", engine.Version)
		return 0
	}
	if slices.Equal(args, []string{"rules", "list"}) {
		for _, r := range checks.Registry() {
			fmt.Fprintln(out, r.ID(), r.Severity, r.Reason)
		}
		fmt.Fprintln(out, "SV-CVE-001 advisory-dependent Package version matches a local OSV advisory")
		return 0
	}
	if args[0] == "db" {
		if err := app.database(ctx, args[1:], out, diag); err != nil {
			return fail(err.Error())
		}
		return 0
	}
	if args[0] != "scan" {
		return fail("unknown command, see skillvigil help")
	}
	var opts engine.Options
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	offline := fs.Bool("offline", false, "never provision a database")
	refresh := fs.Bool("update-db", false, "refresh managed snapshots")
	fs.BoolVar(&opts.SkipCVE, "skip-cve", false, "skip dependency checks")
	fs.IntVar(&opts.Workers, "workers", 4, "worker count")
	fs.StringVar(&opts.FailOn, "fail-on", "high", "threshold")
	format := fs.String("format", "text", "report format")
	var dbFlags databaseFlags
	dbFlags.register(fs)
	paths, err := positionals(fs, args[1:])
	if err != nil {
		return fail("invalid scan arguments, see skillvigil help")
	}
	if len(paths) != 1 || (*format != "text" && *format != "json") {
		return fail("expected one directory and text or json format")
	}
	opts.Path = paths[0]
	bootstrapFailed := false
	if err := opts.Validate(); err != nil {
		return fail(err.Error())
	}
	if *refresh && (*offline || opts.SkipCVE) {
		return fail("refresh conflicts with offline mode or skipped CVE checks")
	}
	if opts.SkipCVE {
		opts.Database.Status = "skipped"
		if dbFlags.file != "" || dbFlags.config != "" {
			return fail("cannot combine explicit database settings with --skip-cve")
		}
	} else {
		p, override, err := dbFlags.resolve(opts.Path)
		if err != nil {
			return fail(err.Error())
		}
		if override && *refresh {
			return fail("database overrides are read-only")
		}
		_, statErr := os.Lstat(p)
		if !override && (*refresh || !*offline && os.IsNotExist(statErr)) {
			// Check the target is a valid directory before provisioning.
			root, err := discovery.Open(opts.Path)
			if err != nil {
				return fail(err.Error())
			}
			root.Close()
			if err := app.updates.Update(ctx, p, *refresh, diag); err != nil {
				if *refresh || ctx.Err() != nil {
					return fail(err.Error())
				}
				fmt.Fprintln(diag, err.Error())
				bootstrapFailed = true
			}
		}
		db, err := advisory.Open(p)
		if err != nil {
			if override {
				return fail("invalid database override, no fallback attempted")
			}
			if !os.IsNotExist(err) {
				return fail("invalid managed database, use db update or import a verified database to repair")
			}
			opts.Database.Status = "missing"
		} else {
			defer db.Close()
			if override && db.Verify() != nil {
				return fail("database override failed integrity verification")
			}
			opts.Matcher = db
			opts.Database = db.Meta
			app.age(opts.Database, diag)
		}
	}
	report, err := engine.Run(ctx, opts)
	if err != nil {
		return fail(err.Error())
	}
	if bootstrapFailed && opts.Matcher == nil {
		report.Status = "incomplete"
		report.Coverage["cve"].Status = "incomplete"
		report.Errors = append(report.Errors, discovery.Issue{Path: ".", Reason: "first-use OSV provisioning failed"})
	}
	if *format == "json" {
		err = json.NewEncoder(out).Encode(report)
	} else {
		_, err = io.WriteString(out, render(report))
	}
	if err != nil {
		return fail("cannot write report")
	}
	return report.ExitCode()
}

func render(r engine.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "SkillVigil %s | %s | %s (threshold %s)\n", r.Version, r.Status, r.Decision, r.Threshold)
	fmt.Fprintf(&b, "%d files, %d skills, %d findings, %d links, %d special, %d dependency files, %d packages checked | database %s\n", r.Counts.Files, len(r.Skills), len(r.Findings), r.Counts.Links, r.Counts.Special, r.Counts.Dependencies, r.Counts.Packages, r.Database.Status)
	snapshots(&b, r.Database)
	for _, s := range r.Skills {
		fmt.Fprintf(&b, "Skill %q\n", s)
	}
	for _, f := range r.Findings {
		if f.Package != nil {
			fmt.Fprintf(&b, "%s %s@%s (%s) | OSV %v | aliases %v | fixes %v\n", f.Package.Ecosystem, f.Package.Name, f.Package.Version, f.Package.Kind, f.IDs, f.Aliases, f.Fixes)
		}
		fmt.Fprintf(&b, "%q:%d:%d [%s] %s %s (confidence %s, skill %q)\n  %s\n", f.Path, f.Line, f.Column, f.Severity, f.RuleID, f.Reason, f.Confidence, f.Skill, f.Remediation)
	}
	for _, id := range slices.Sorted(maps.Keys(r.Coverage)) {
		c := r.Coverage[id]
		fmt.Fprintf(&b, "%s %s (%d files checked)\n", id, c.Status, c.Checked)
		for _, eco := range slices.Sorted(maps.Keys(c.Ecosystems)) {
			e := c.Ecosystems[eco]
			fmt.Fprintf(&b, "  %s %s (%d/%d files checked, %d packages checked)\n", eco, e.Status, e.Checked, e.Files, e.Packages)
		}
	}
	for _, e := range r.Exclusions {
		fmt.Fprintf(&b, "Excluded %q: %s\n", e.Path, e.Reason)
	}
	for _, e := range r.Errors {
		fmt.Fprintf(&b, "Incomplete %q: %s\n", e.Path, e.Reason)
	}
	return b.String()
}
