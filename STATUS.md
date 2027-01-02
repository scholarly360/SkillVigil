# Implementation status

**2026-12-30 · M3 implemented.** SkillVigil 0.3.0 is built at `bin/skillvigil.exe` on Windows amd64 with CGO disabled. Analysis stays local. A CVE-enabled scan can provision a missing default database. Use `--offline` to prevent downloads.

## Implemented scope

- **Example harmful skills (2027-01-02, documentation and fixtures only)** — Added `examples_harmful_skills/` with eight inert synthetic demo skills and a README, and a root README section that uses them. Each demo triggers only an implemented check: SV-PERM-001, SV-INST-001, SV-SEC-001, SV-TEXT-001 and SV-CVE-001. One folder holds near misses that produce no findings. No Go code changed and no automated test covers the examples, so the documented results were checked by hand with the rebuilt 0.3.0 binary. Exfiltration, download-and-execute, persistence, hidden HTML comments, obfuscation and binaries have no demos because they are not detected yet. Medium findings (SV-INST-001, SV-TEXT-001) pass at the default `high` threshold and fail at `--fail-on medium`. Manual checks: each static demo scan, the whole-folder scan (exit 1, 9 findings, 9 skills, identical JSON at one and four workers), folder 05 with an isolated synthetic database (exit 1, two SV-CVE-001 findings), with `--skip-cve` (exit 0) and offline without a database (exit 3). Neither the key-marker body nor a raw U+202E appeared in any output.

- **M3 provisioning** — Only `internal/updater` imports net/http in production code. The fixed OSV set covers npm, PyPI, Go, crates.io, Maven, NuGet, RubyGems and Packagist independently of the target. Requests use HTTPS, no redirects, bounded streaming, deadlines and at most three attempts. Progress and stale warnings go to stderr.
- **Cache lifecycle** — Valid snapshots are reused indefinitely. Age is based on the latest OSV modification per ecosystem. More than 168 hours triggers a warning. Refresh is explicit through `db update` or `scan PATH --update-db`. Invalid overrides and corrupt caches fail without automatic repair. Offline scans retain local findings and report missing required coverage.
- **Recovery** — Local imports and updates share a platform file lock. The updater rechecks first use under lock, builds all eight indexes on the cache filesystem and verifies the sealed database before replacement. Controlled failures clean up staging. A hard kill can leave ignored temporary files. No new dependencies were added.
- **Live OSV compatibility fix (2026-12-31)** — The first real `scan .` failed because OSV import aborted on legitimate upstream records: affected entries with no versions or ranges, entries without a package, package names outside ecosystem rules (for example `novu/api`), and ecosystem variants such as `Packagist:https://packages.drupal.org/8`. Import now omits those entries and records the count as `skipped_entries` per ecosystem. `db status` prints it. Structural damage, half-specified packages, bad IDs, duplicates and wrong-ecosystem archives are still rejected. Skipped entries are a coverage gap, not matches. Verified by importing and verifying all eight live snapshots into an isolated cache with the rebuilt binary. A synthetic regression test covers each case.

The M2 review added per-ecosystem file and package counters under `coverage.cve.ecosystems`, sorting of OSV events by ecosystem version, npm alias handling and continued PyPI pins with pip hashes. OSV ZIP imports reject duplicate JSON keys. External configuration now rejects duplicate and unknown fields. Storage remains compatible with existing schema 1 images. No new Go modules were needed for these changes.

- **M1** — Rooted discovery, skill ownership, bounded concurrent scans, YAML frontmatter, four local rules, deterministic reporting and independent coverage and policy decisions remain available.
- **Storage** — `internal/advisory` manages sealed schema 1 bbolt files, ecosystem package indexes, UTC modification and import dates, source ZIP hashes, image checksums, structural verification and staged replacement. A ZIP refreshes one ecosystem. Portable image import replaces the managed database. Export requires a new destination.
- **Matching** — `internal/dependency` parses npm v2/v3 lockfiles and exact PyPI pins, plus specific Go, Cargo, Maven, NuGet, RubyGems and Packagist formats. `internal/checks` accepts a read-only matcher. SV-CVE-001 preserves package evidence, locations, IDs, CVEs, fixes and declared or resolved version kind. Explicit versions and ordered intervals are supported. Withdrawn advisories are ignored. Matching aliases merge transitively.
- **CLI** — Added db status, verify, import and export. Selection prioritizes --db, SKILLVIGIL_DB_PATH, an explicit external JSON --config and the managed cache. Invalid overrides fail without fallback. Missing required coverage returns 3 while preserving policy decisions. Unknown severity stays visible below all thresholds. The [database guide](docs/DATABASE.md) gives formats, limits and examples.
- **Dependencies** — Reviewed module declarations and APIs and pinned bbolt v1.5.1, deps.dev/util/semver at d305aa4f6a17, go-cvss v0.6.4, go-toml/v2 v2.2.4, x/mod v0.27.0 and x/sys v0.45.0. Retained go.yaml.in/yaml/v3 v3.0.6. The Go checksum verification passed. No target packages were installed.

## Verification

Go 1.27.5 on Windows amd64. Used repository-local Go caches under bin/ with a module boundary around the ignored download cache. After fetching development modules, ran with GOPROXY=off and CGO_ENABLED=0.

| Command or check | Result |
| --- | --- |
| `gofmt -w cmd internal`, `go mod tidy`, `go mod verify`, `go vet ./...` | Passed |
| `go test ./...` and `go test -count=1 ./...` | All nine packages passed. Windows lacked ordinary symlink creation privileges, so TestLinks skipped. Hard-link and junction tests passed. |
| `go test -cover ./...` | Updater 73.6%, advisory 75.1%, dependency 84.6%, checks 92.7%, CLI 92.2%, engine 87.6%, artifact 88.4%, discovery 81.8%. Command 0% because integration tests launch a separate binary. |
| `go build -o bin/skillvigil.exe ./cmd/skillvigil` | Passed. Version 0.3.0, CGO_ENABLED=0 confirmed with go version -m. |
| `go build ./...` with GOOS=linux and GOOS=darwin | Both amd64 cross-compilation checks passed |
| M1 clean and review scans with --offline --skip-cve | Exits 0 and 1. SV-PERM-001 remains at line 4. |
| Synthetic npm and PyPI ZIP imports in an isolated cache, export and db verify | All exited 0. Both ecosystems retained. No production advisory data used. |
| `skillvigil scan testdata/dependencies --offline --db bin/m2-demo/synthetic.db` | Exit 1, complete, BLOCK. Two SV-CVE-001 findings on package-lock.json line 7 and requirements.txt line 2. The local demo database is an ignored build artifact. |
| Failure and determinism tests | Corrupt or incorrect imports preserve the last good file. Invalid overrides return 2. Missing coverage returns 3. Complete JSON matched across one and four workers. |
| M2 regression checks | Verified the prior synthetic database with the rebuilt executable. npm and PyPI each reported one checked file and one checked package. An npm-only import preserved BLOCK with incomplete PyPI coverage. Ambiguous JSON was rejected without changing the cache. |
| M3 injected HTTP tests | Eight GETs on first use, eight total for four concurrent first scans. Zero additional requests on reuse, offline scans, skipped checks, stale scans, overrides, invalid options or corrupt-cache detection. Each explicit refresh fetched a new set. |
| M3 failure and timing tests | Passed seven-day boundary, timeout, size, redirect, lock cancellation, interrupted transfer, truncating retry, failed bootstrap recovery and invalid final archive tests. Prior database remained byte-identical after failed refresh. |

Initial validation exposed a Go cache traversal problem, a test expecting the package key line instead of its version line, and Windows denying ancestor inspection during config resolution. Fixed cache isolation, corrected the assertion and used the Windows file handle to resolve final paths.

## Remaining limitations

- Tested only synthetic OSV archives and injected transports. Live OSV availability, full upstream snapshot compatibility, import throughput and large-database memory use remain unverified. A checksum cannot authenticate an advisory publisher.
- Match results indicate version evidence only. They do not establish installation, runtime reachability or exploitability. Unsupported ranges, unpinned dependencies, unavailable ecosystems and unsupported recognized formats remain coverage gaps. No resolution from go.sum alone.
- The latest advisory modification date approximates snapshot age. A recently retrieved archive can already trigger a stale warning. Concurrency tests exercised independent lock handles within one process. Separate process crashes and power loss were not simulated.
- M1 Markdown checks remain heuristic. The filesystem is not an atomic snapshot. Native Linux, macOS, arm64, Unix FIFO and race runs remain unverified.

## Milestones

- [x] M1 Local CLI and deterministic inspection
- [x] M2 Offline advisory store and matching
- [x] M3 Automatic bootstrap and refresh
- [ ] M4 Agent formats, policy and correlation
- [ ] M5 Reports, baselines and cross-platform release

Next is M4, broader agent formats, trusted policy and evidence correlation. No M4 implementation was started.
