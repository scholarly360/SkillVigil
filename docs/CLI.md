# SkillVigil CLI

M1 through M3 are implemented. M4 and M5 describe proposals.

## M1 · Local review

```text
skillvigil help
skillvigil version
skillvigil rules list
skillvigil scan PATH [--offline] [--skip-cve] [--format text|json]
                     [--fail-on low|medium|high|critical] [--workers N]
```

Options can follow PATH. A directory can contain zero or more skills. Text is the default. The failure threshold defaults to high and includes higher severities. All findings remain visible. Workers default to 4 and accept 1–16. Worker count leaves finding order unchanged.

Analysis runs offline. By default a missing managed database triggers first-use provisioning. `--offline` disables provisioning and still requests local vulnerability checks. `--skip-cve` skips those checks and avoids opening the database. Dependency files with no available matcher make coverage incomplete unless skipped.

```sh
skillvigil scan testdata/review --offline --skip-cve --workers 2 --format json
```

Expect exit 1 with SV-PERM-001 on line 4. Capture stdout separately from stderr even on nonzero exits.

### Report and process contract

JSON stdout contains one schema v1 report for a reportable scan. Progress and diagnostics go to stderr. Fatal setup errors can prevent report creation. The report includes version, scan status, policy decision, coverage by check, skills, counts, exclusions, errors, database metadata and findings. Explicit skips appear as skipped.

Each finding includes rule ID, severity, confidence, skill, relative slash path, original 1-based line, safe reason and remediation. No source excerpts or secret values. Dependency findings include package coordinates, advisory identifiers and available fixes when known.

Evaluate exit codes in the order shown. Preserve the policy decision when required coverage is incomplete.

| Exit | Meaning |
| --- | --- |
| 2 | Invalid arguments or fatal setup failure |
| 3 | Required checks incomplete, even if findings meet the threshold |
| 1 | Completed with a finding at or above the threshold |
| 0 | Completed below threshold, possibly with lower-severity findings |

## M2 · Local advisory data

```text
skillvigil scan PATH [--db FILE] [--config FILE]
skillvigil db status [--db FILE] [--format text|json]
skillvigil db verify [--db FILE] [--format text|json]
skillvigil db import FILE
skillvigil db import SNAPSHOT.zip --ecosystem PyPI
skillvigil db export FILE [--db FILE]
```

M2 adds local status, integrity verification, validated imports and portable exports. Resolve the database in descending priority from `--db FILE`, `SKILLVIGIL_DB_PATH`, explicitly trusted configuration and finally `os.UserCacheDir()/skillvigil/db/osv.db`. Overrides select an existing read-only SkillVigil database. Invalid overrides must surface an error without fallback or download. Imports target the managed cache.

See the [database guide](DATABASE.md) for the trusted configuration schema, valid ecosystem names, integrity checks and synthetic examples. All database commands accept `--format text|json`. Status, verify and export also accept `--config FILE`.

In a scan report, `coverage.cve.ecosystems` groups recognized dependency files by ecosystem. Each entry has a `status` of complete, incomplete or skipped, plus `files`, `files_checked` and `packages_checked`. The file count covers admitted entries only. Partial files can contribute package matches and checked coordinates without counting as fully checked files. Use the top-level status and errors to identify omitted files and traversal limits.

## M3 · Provisioning and refresh

```text
skillvigil scan PATH
skillvigil db update [--format text|json]
skillvigil scan PATH --update-db [--format text|json]
```

| Situation | Behavior |
| --- | --- |
| First eligible scan without a managed database | Download all supported snapshots before discovery. If provisioning fails, run local checks and report incomplete coverage with exit 3. |
| Valid managed cache | Reuse regardless of age or ecosystem coverage. Warn on stderr for each snapshot older than seven days. |
| Offline and missing required database | Perform local checks and exit 3 for unavailable dependency matching. |
| Read-only override | Validate and use only the selected database. No provisioning or fallback. |
| Explicit refresh | Replace the managed cache as one verified unit. On failure exit 2 and preserve any previous database. |
| Corrupt cache | Exit 2 without automatic download. Repair with an explicit update or trusted image import. |

Refresh conflicts with `--offline`, `--skip-cve` and all database overrides, including the environment variable. Invalid combinations exit 2 before any request. Help, version, rule listing, status, verification, import and export require no network. Download progress and warnings remain on stderr even with JSON output. See [database provisioning](DATABASE.md) for timeouts, retries and snapshot provenance.

## M4–M5 · Extended review

M4 proposes `rules explain RULE_ID`, `inspect PATH`, and scan options `--only RULE_ID` and `--policy FILE` for explicitly trusted YAML. PASS, REVIEW and BLOCK describe policy decisions. Completeness remains separate.

M5 proposes `--format sarif|html`, `--output FILE`, `baseline create PATH --output FILE` and `baseline compare PATH --baseline FILE`. Store trusted baselines outside the target. Exact policy mapping, selection syntax and baseline exit behavior remain open in [status](../STATUS.md).
