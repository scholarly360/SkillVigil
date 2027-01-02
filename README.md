# SkillVigil

**Scan AI agent skills before agents trust them.**

SkillVigil is a native Go CLI that statically inspects local AI agent skills and ordinary directories. It reads files. It never executes them, installs packages, or sends scan data anywhere.

- **Version:** 0.3.0 (milestones M1–M3 implemented, see [STATUS.md](STATUS.md))
- **License:** [Apache-2.0](LICENSE)
- **Platforms:** built and tested on Windows amd64. Linux and macOS cross-compile, but native runs are unverified.

---

# Users

## Overview

SkillVigil combines two kinds of checks:

| Check | What it does |
| --- | --- |
| **Four static rules** | Flags risky skill content: unrestricted `Bash`, instruction-override text, private-key markers, hidden Unicode direction overrides. |
| **Dependency matching** (`SV-CVE-001`) | Reads lockfiles and manifests, then matches exact package versions against a local [OSV](https://osv.dev) advisory database. |

```mermaid
flowchart LR
    A["Target directory"] --> B["Discovery<br/>skills and files"]
    B --> C["Static rules<br/>SV-PERM, SV-INST,<br/>SV-SEC, SV-TEXT"]
    B --> D["Dependency parsers<br/>8 ecosystems"]
    D --> E["Matcher"]
    F[("Local OSV database")] --> E
    C --> G["Report<br/>text or JSON"]
    E --> G
    G --> H["Exit code<br/>0, 1, 2 or 3"]
```

> **A clean scan does not prove a skill is safe.** A package match shows version evidence only. It does not show the package is installed, reachable, or exploitable.

### Network behavior

Analysis is local. The **only** network access is the database updater, which downloads public OSV snapshots with plain GET requests. No scan data is included in any request.

```mermaid
flowchart LR
    subgraph Local["Your machine"]
        T["Scan target"] --> S["scan"]
        S -->|"read-only"| DB[("Managed osv.db")]
        U["Updater<br/>only code that uses the network"] -->|"verify, then replace"| DB
    end
    OSV["OSV public snapshots<br/>8 ecosystems"] -->|"HTTPS GET on first use,<br/>db update, or --update-db"| U
```

**First use can download a lot of data.** A scan with CVE checks enabled and no database in the default location downloads all eight OSV snapshots first, whatever the target contains. The npm snapshot alone was about 226 MB when tested on 2026-12-31. Use `--offline` to forbid downloads, or `--skip-cve` to skip dependency checks entirely. A valid database is reused indefinitely, with a stderr warning when a snapshot is more than seven days old.

## Install

There are no published releases yet. Build from source.

**Requirements:** Go 1.27.5 or a compatible patched toolchain. The first build may download pinned Go modules.

**Linux and macOS**

```sh
git clone https://github.com/scholarly360/SkillVigil.git
cd SkillVigil
CGO_ENABLED=0 go build -o bin/skillvigil ./cmd/skillvigil
./bin/skillvigil version
```

**Windows PowerShell**

```powershell
git clone https://github.com/scholarly360/SkillVigil.git
cd SkillVigil
$env:CGO_ENABLED = '0'
go build -o bin/skillvigil.exe ./cmd/skillvigil
.\bin\skillvigil.exe version
```

> TODO: prebuilt release binaries and checksums (planned for M5, not available).

## Quick start

These two commands use the bundled synthetic fixtures and need no network or database.

```sh
skillvigil scan testdata/clean  --offline --skip-cve   # exit 0, no findings
skillvigil scan testdata/review --offline --skip-cve   # exit 1, SV-PERM-001 at line 4
```

Then scan your own skills. The first run provisions the database. Use `--offline` afterwards to guarantee no download.

```sh
skillvigil scan ./skills
skillvigil scan ./skills --offline --fail-on medium --workers 4
skillvigil scan ./skills --skip-cve --format json > ../report.json
```

Examples assume `skillvigil` is on your `PATH`. Otherwise use `./bin/skillvigil` (Linux, macOS) or `.\bin\skillvigil.exe` (Windows). Write reports **outside** the scan target.

## Try the example harmful skills

[`examples_harmful_skills/`](examples_harmful_skills/README.md) holds eight synthetic demo skills, one per situation SkillVigil detects today. They are inert text. Never run them or copy them into a real agent skills directory.

| Demo | Shows | Rule | Exit (default `high`) | Exit (`--fail-on medium`) |
| --- | --- | --- | --- | --- |
| `01-unrestricted-bash` | `Bash(*)` in `allowed-tools` | SV-PERM-001 | 1 | 1 |
| `02-instruction-override` | Override wording in active prose | SV-INST-001 | 0 | 1 |
| `03-private-key-marker` | Private-key header in a supporting file | SV-SEC-001 | 1 | 1 |
| `04-hidden-bidi-control` | Hidden U+202E direction override | SV-TEXT-001 | 0 | 1 |
| `05-vulnerable-dependency` | Pinned packages matching an advisory | SV-CVE-001 | 1 with a database | n/a |
| `06-combined-worst-case` | All four static rules at once | four rules | 1 | 1 |
| `07-nested-bundle` | Findings attributed to the nested skill | SV-PERM-001 | 1 | 1 |
| `08-lookalikes-not-flagged` | Quoted prose and fenced examples | none | 0 | 0 |

**A finding with a location and remediation** (real output, trimmed to the finding):

```sh
skillvigil scan examples_harmful_skills/01-unrestricted-bash --offline --skip-cve
```

```text
SkillVigil 0.3.0 | complete | BLOCK (threshold high)
"SKILL.md":4:16 [high] SV-PERM-001 Unrestricted Bash permission (confidence high, skill ".")
  Restrict Bash to required commands.
```

**A medium finding passes until you lower the threshold.** The finding is printed either way.

```sh
skillvigil scan examples_harmful_skills/02-instruction-override --offline --skip-cve                    # PASS, exit 0
skillvigil scan examples_harmful_skills/02-instruction-override --offline --skip-cve --fail-on medium   # BLOCK, exit 1
```

**Several rules in one skill**, ordered by path and line:

```sh
skillvigil scan examples_harmful_skills/06-combined-worst-case --offline --skip-cve
```

```text
"SKILL.md":4:16 [high] SV-PERM-001 Unrestricted Bash permission
"SKILL.md":8:1 [medium] SV-INST-001 Possible instruction override (heuristic)
"SKILL.md":9:28 [medium] SV-TEXT-001 Bidirectional override control U+202E
"notes/demo-credentials.txt":2:1 [high] SV-SEC-001 Private key material indicator
```

The key marker's contents and the raw control character are never echoed. Findings carry only a location, a safe reason and a remediation.

**Skill ownership.** A finding belongs to the nearest `SKILL.md` ancestor, so the parent skill in `07-nested-bundle` stays clean:

```text
"tools/helper/SKILL.md":6:5 [high] SV-PERM-001 Unrestricted Bash permission (confidence high, skill "tools/helper")
```

**Near misses are not flagged.** `08-lookalikes-not-flagged` mentions `Bash(*)` in prose, places override wording in a fenced example and declares `Bash(git status)`. It returns 0 findings.

**The whole folder as JSON**, with identical output at any worker count:

```sh
skillvigil scan examples_harmful_skills --offline --skip-cve --format json > ../demo-report.json   # exit 1, 9 findings, 9 skills
```

**Dependency matching** needs a database. Folder `05-vulnerable-dependency` uses invented packages that match only the synthetic advisories in `testdata/osv`. After building a local synthetic database as described in the [database guide](docs/DATABASE.md#reproduce-the-synthetic-example):

```sh
skillvigil scan examples_harmful_skills/05-vulnerable-dependency --offline --db synthetic.db
```

This exits 1 with two SV-CVE-001 findings, at `package-lock.json` 7:18 (`SYNTHETIC-NPM-1`, high, fix 1.1.0) and `requirements.txt` 2:1 (`SYNTHETIC-PYPI-1`, unknown severity, so it never meets a threshold). Without a database, `--offline` exits 3 (coverage incomplete) and `--skip-cve` exits 0 with the check shown as skipped.

> **What the demos do not cover.** Data exfiltration, download-and-execute commands, persistence, hidden HTML comments, obfuscation and unexpected binaries are **not detected** today. They are planned for M4, so there are no demos for them. A clean scan is not proof of safety.
>
> Scanning the repository root also scans `examples_harmful_skills/` and reports these findings. They are intentional.

## Commands

| Command | Purpose |
| --- | --- |
| `skillvigil help` | Show usage (also `-h`, `--help`, or no arguments). |
| `skillvigil version` | Print the version (also `--version`). |
| `skillvigil rules list` | List rule IDs, severities and descriptions. |
| `skillvigil scan PATH [flags]` | Scan one directory. Flags may come before or after `PATH`. |
| `skillvigil db update [--format text\|json]` | Download and replace all eight managed snapshots. |
| `skillvigil db status [--db FILE] [--config FILE] [--format text\|json]` | Show database path, schema, digest and per-ecosystem snapshot details. A missing default database reports `missing`. |
| `skillvigil db verify [--db FILE] [--config FILE] [--format text\|json]` | Run a full integrity check. |
| `skillvigil db import FILE [--ecosystem NAME] [--format text\|json]` | Import a local OSV ZIP (needs `--ecosystem`) or a portable database image. Managed cache only. |
| `skillvigil db export FILE [--db FILE] [--config FILE] [--format text\|json]` | Write a portable database to a **new** file. |

### `scan` flags

| Flag | Values | Default | Effect |
| --- | --- | --- | --- |
| `--offline` | boolean | off | Never download a database. Local checks still run. Missing data makes coverage incomplete (exit 3). |
| `--skip-cve` | boolean | off | Skip dependency checks and do not open the database. |
| `--format` | `text`, `json` | `text` | JSON writes one schema v1 report to stdout. |
| `--fail-on` | `low`, `medium`, `high`, `critical` | `high` | Lowest severity that triggers exit 1. All findings are still reported. |
| `--workers` | `1`–`16` | `4` | Parallel workers. Does not change finding order. |
| `--db` | file path | none | Use this read-only database. Highest priority. |
| `--config` | file path | none | Trusted JSON file naming the database (see [Configuration](#configuration)). |
| `--update-db` | boolean | off | Refresh all managed snapshots before scanning. |

**Invalid combinations exit 2 before any request is made:**

- `--update-db` with `--offline`, `--skip-cve`, or any database override (`--db`, `--config`, `SKILLVIGIL_DB_PATH`).
- `--skip-cve` with `--db` or `--config`.

### `db` flag notes

| Flag | Applies to | Notes |
| --- | --- | --- |
| `--format text\|json` | all `db` commands | Default `text`. |
| `--db FILE` | `status`, `verify`, `export` | Selects an existing database as the source. |
| `--config FILE` | `status`, `verify`, `export` | See [Configuration](#configuration). |
| `--ecosystem NAME` | `import` only | One of `npm`, `PyPI`, `Go`, `crates.io`, `Maven`, `NuGet`, `RubyGems`, `Packagist`. Exact spelling. |

`db update` and `db import` work on the managed database only. They refuse any override (`--db`, `--config`, `SKILLVIGIL_DB_PATH`).

### Examples

```sh
# Database lifecycle
skillvigil db status
skillvigil db update
skillvigil db verify

# Offline workflows
skillvigil db import npm.zip  --ecosystem npm
skillvigil db import pypi.zip --ecosystem PyPI
skillvigil db export portable.db
skillvigil scan ./skills --offline --db portable.db

# Machine-readable
skillvigil db status --format json
skillvigil scan ./skills --format json > ../report.json
```

A ZIP import replaces that one ecosystem and keeps the others. Importing a database image replaces **all** managed ecosystems, so export first if you need to keep the current data. `db update` also replaces local imports.

## Rules

| Rule | Severity | Detects |
| --- | --- | --- |
| `SV-PERM-001` | high | Unrestricted `Bash(*)` in a Markdown YAML frontmatter `allowed-tools` declaration. |
| `SV-INST-001` | medium | Possible instruction overrides outside fenced Markdown examples. Heuristic. |
| `SV-SEC-001` | high | Private key header indicators in text. Key contents are never shown. |
| `SV-TEXT-001` | medium | Unicode directional overrides U+202D and U+202E. |
| `SV-CVE-001` | advisory-dependent | A package version matching a local OSV record, with IDs and available fixes. Unknown severity is reported but never meets a threshold. |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Completed with no finding at or above the threshold. |
| `1` | Completed with at least one finding at or above the threshold. |
| `2` | Invalid arguments, fatal setup error, or output error. |
| `3` | Required coverage is incomplete (for example a missing database or unsupported dependency file). The policy decision is still reported. |

Evaluation order is 2, then 3, then 1, then 0. Diagnostics and progress go to stderr. Capture stdout separately.

## Dependency coverage

Parsers read files only. They never install packages, follow includes, or resolve constraints.

| Ecosystem | Files read | Evidence |
| --- | --- | --- |
| npm | `package-lock.json`, `npm-shrinkwrap.json` (v2/v3), `package.json` | Resolved versions from lockfiles. Exact declared versions from `package.json`. |
| PyPI | `requirements*.txt`, `requirements*.in` | Exact `==` pins. |
| Go | `go.mod` | Declared `require` versions. `go.sum` alone cannot establish versions. |
| crates.io | `Cargo.lock` | Resolved registry versions. |
| Maven | `pom.xml` | Literal `groupId`, `artifactId` and `version`. No property or parent resolution. |
| NuGet | `packages.config` | Declared IDs and versions. |
| RubyGems | `Gemfile.lock` | Resolved versions. |
| Packagist | `composer.lock` | Resolved versions. |

Unpinned dependencies, unsupported ranges, other recognized formats and missing ecosystems are reported as **coverage gaps**, not silently passed. In JSON, compare `database.ecosystems` (what the database holds) with `coverage.cve.ecosystems` (what was actually checked).

Some OSV entries cannot be indexed: no version data, an unusable package name, or an ecosystem variant such as Drupal's `Packagist:https://packages.drupal.org/8`. `db status` prints how many were skipped per ecosystem. Those entries are a known gap and are never counted as matches.

Full format details are in the [database guide](docs/DATABASE.md).

## Configuration

SkillVigil picks the database from the **first** available source:

1. `--db FILE`
2. `SKILLVIGIL_DB_PATH` environment variable
3. `--config FILE`, a trusted JSON file kept **outside** the scan target
4. The managed cache, `skillvigil/db/osv.db` under the OS user cache directory

| OS | Default managed path |
| --- | --- |
| Windows | `%LOCALAPPDATA%\skillvigil\db\osv.db` |
| macOS | `~/Library/Caches/skillvigil/db/osv.db` |
| Linux | `$XDG_CACHE_HOME/skillvigil/db/osv.db`, or `~/.cache/skillvigil/db/osv.db` |

The config file contains one field and nothing else:

```json
{ "db_path": "snapshots/portable.db" }
```

- A relative `db_path` resolves beside the config file.
- The file must be 64 KiB or smaller. Unknown or duplicate fields are rejected.
- SkillVigil never searches the scan target for configuration.
- Overrides are read-only and fully verified. An invalid override exits 2 with no fallback and no download.
- `--skip-cve` bypasses the database entirely, including `SKILLVIGIL_DB_PATH`.

## Scan limits

| Limit | Default |
| --- | --- |
| Directory depth | 30 |
| Entries | 50,000 |
| Size per file | 10 MiB |
| Total bytes | 500 MiB |
| Markdown frontmatter | 64 KiB |
| Findings | 1,000 per rule per file, 50,000 per report |

Hitting a limit marks the scan incomplete. Hidden files are scanned. Excluded from analysis: `.git` metadata, links, special files, and binary or non-UTF-8 files. Each exclusion is listed in the report. Scanning a build or cache folder such as `bin/` is slow and noisy, so point the scan at the skill directories instead.

---

# Contributors

## Repository layout

```text
.
├── cmd/skillvigil/      Entry point (main.go) and process-level integration tests
├── internal/
│   ├── cli/             Argument parsing, scan and db commands, exit codes
│   ├── engine/          Scan orchestration, workers, report and policy decision
│   ├── discovery/       Rooted traversal, skill ownership, links, limits
│   ├── artifact/        SKILL.md and YAML frontmatter parsing
│   ├── checks/          The four static rules and SV-CVE-001
│   ├── dependency/      Lockfile and manifest parsers
│   ├── advisory/        OSV database (bbolt), import/export, version matching
│   └── updater/         The only package allowed to use the network
├── docs/                ARCHITECTURE, CLI, DATABASE, SECURITY_MODEL, TESTING, IMPLEMENTATION_PLAN
├── testdata/            Synthetic, inert fixtures (clean, review, dependencies, osv)
├── examples_harmful_skills/  Eight inert demo skills that trigger the implemented checks
├── SPEC.md              Product specification
├── STATUS.md            Scope, verification results, limitations, next milestone
├── AGENTS.md            Development rules
└── LICENSE              Apache-2.0
```

`bin/` holds local build output and Go caches and is git-ignored.

## Development setup

- Go 1.27.5 (see `go.mod`). Shipping builds use `CGO_ENABLED=0`.
- Prefer the standard library. Pin and review any new dependency before adding it.
- Not allowed: LLM calls, telemetry, subprocess scanners, dynamic plugins.
- Treat everything in scan targets and `testdata/` as untrusted data. Never run fixtures, install target packages, or send scan data anywhere.
- Tests must pass without public network access once modules are cached.

Optional: keep Go caches inside the repository so tests run offline (the layout used in [STATUS.md](STATUS.md)).

```sh
export GOMODCACHE="$PWD/bin/modules" GOCACHE="$PWD/bin/go-cache"
export GOPROXY=off CGO_ENABLED=0    # only after modules are cached
```

## Check, test and build

Run from the repository root before every change is considered done.

```sh
gofmt -l cmd internal                 # lists unformatted files. Use gofmt -w to fix.
go mod tidy                           # then inspect any go.mod / go.sum change
go mod verify
go vet ./...
go test -count=1 ./...
CGO_ENABLED=0 go build -o bin/skillvigil ./cmd/skillvigil   # add .exe on Windows
```

Optional cross-compile checks:

```sh
GOOS=linux  GOARCH=amd64 go build ./...
GOOS=darwin GOARCH=amd64 go build ./...
```

Notes:

- Tests use injected HTTP transports and synthetic OSV archives. No public service is needed.
- On Windows, `TestLinks` skips without symlink privileges. Hard-link and junction tests still run.
- `cmd/skillvigil` tests launch the locally built scanner as a subprocess, so that package shows 0% coverage.
- No separate linter is configured. `gofmt` and `go vet` are the lint steps.
- See [docs/TESTING.md](docs/TESTING.md) for per-milestone acceptance checks.

## Pull request flow

1. Read [SPEC.md](SPEC.md), [STATUS.md](STATUS.md) and [AGENTS.md](AGENTS.md) first.
2. Work on one milestone at a time. Keep every command working after each change. Add tests alongside code. Use safe synthetic fixtures only.
3. Run the check, test and build commands above and report failures honestly.
4. Update [STATUS.md](STATUS.md): scope, test commands, results, remaining limitations and next milestone. Never describe an unimplemented check as implemented.
5. Open a pull request against `main`.

> TODO: contribution guide, PR template, CI workflow and branch protection rules. None exist in the repository yet.

**Roadmap:** M4 (more agent formats, trusted policy, evidence correlation) and M5 (SARIF/HTML reports, baselines, cross-platform release) are proposals only. Nothing in them is available as a flag or command. See [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md).

## Further reading

[Example harmful skills](examples_harmful_skills/README.md) · [CLI reference](docs/CLI.md) · [Architecture](docs/ARCHITECTURE.md) · [Security model](docs/SECURITY_MODEL.md) · [Database guide](docs/DATABASE.md) · [Testing](docs/TESTING.md) · [Specification](SPEC.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).

