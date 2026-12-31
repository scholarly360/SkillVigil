# Testing strategy

See [STATUS.md](../STATUS.md) for actual runs. Use only synthetic data and temporary directories. Treat fixtures as inert bytes. Never execute target content, install target packages or send fixture data to a service. CLI subprocess tests may launch only the locally built scanner.

## Development checks

Use the module toolchain and review pinned dependencies before fetching them. Run `gofmt -w` on changed Go files and `go mod tidy`, then inspect module changes. With dependencies cached, run the following from the repository root starting in M1. Set `GOPROXY=off` and `CGO_ENABLED=0` in the test environment. Create bin/ first and use an .exe suffix on Windows.

```sh
go vet ./...
go test ./...
go build -o bin/skillvigil ./cmd/skillvigil
```

Record toolchain, OS, architecture, command results, omissions and next milestone. A build matching no packages provides no executable verification.

## M1 acceptance

Run the built binary from the repository root with bin/ on PATH.

```sh
skillvigil scan testdata/clean --offline --skip-cve
skillvigil scan testdata/review --offline --skip-cve --format json
skillvigil scan testdata/review --offline --skip-cve --format json --workers 1
skillvigil scan testdata/review --offline --skip-cve --format json --workers 4
```

Assert exit 0 and zero findings for clean. Assert exit 1 and SV-PERM-001 at line 4 for review. Decode stdout as a single schema v1 document and compare ordered findings across worker counts. Capture stderr separately. Check both streams for synthetic secret sentinels, excerpts and unescaped terminal controls.

| Layer | Cases and expected invariants |
| --- | --- |
| Discovery | Hidden trees, .git exclusions, nested and absent manifests, shared siblings, permission errors, links inside and outside root, Windows junctions and special files. Assert ownership and omission counts. |
| Limits | Use reduced injected budgets at boundary and one over for depth, bytes per file, total bytes and entries. Grow a file during reading. Ensure reads stay bounded and omissions deterministic. |
| Parsing and checks | Table-test all four [M1 rules](IMPLEMENTATION_PLAN.md) with positive and near-miss examples, malformed frontmatter, quoted prose, fenced Markdown, synthetic key markers, Unicode and CRLF locations. |
| Engine | Count parses, vary completion order, duplicate findings, inject read failures and cancel work. Assert one parse per artifact, stable aggregation and worker shutdown. |
| CLI | Check help, version, rules, flags after PATH, threshold boundaries, invalid options (2), missing required matching (3), explicit skips and simultaneous failure and incomplete coverage (3 with policy failure preserved). |

## M2 acceptance

Run `go test -count=1 ./...` with cached modules and GOPROXY=off. The command test builds the scanner and uses an isolated temporary cache. It packages the two synthetic JSON records under testdata/osv as local ZIPs, imports both, verifies the database and scans testdata/dependencies through a portable export. Expected results are exit 1 with SV-CVE-001 on package-lock.json line 7 and requirements.txt line 2. The [database guide](DATABASE.md) includes a manual example.

The CLI tests compare complete JSON at worker counts 1 and 4. They verify a missing ecosystem yields exit 3 while preserving BLOCK, an invalid override exits 2 without fallback, and the original override bytes remain unchanged. Store tests exercise damaged checksums, incorrect index counts, foreign schemas, alias groups, invalid ZIP content, version boundaries, scores and replacement rollback.

## M3 acceptance

Run `go test -count=1 ./internal/cli ./internal/updater ./internal/advisory`. The provisioning tests inject an HTTP transport and clock, use an isolated temporary cache and generate all eight ZIPs in memory. No public service or local HTTP listener is needed.

- Assert exactly one GET for each approved URL on a first clean scan. Reuse the cache with a different target and verify the request count stays constant. Check offline, skipped, stale, invalid argument and override paths, including missing overrides.
- Advance the clock from exactly seven days to one second later. Only the latter warns. Verify JSON stdout and stderr separately.
- Race four bootstrap callers and expect eight requests total. Cancel a second lock waiter. Reject redirects, unexpected ecosystems, excessive lengths and streamed overflow.
- Interrupt the third archive, then supply a wrong ecosystem in the last archive of a separate refresh. Compare the entire previous database after each failure. Confirm retries truncate partial downloads and a failed first use can recover on the next scan.

## Coverage goals by milestone

Additional M2 regression tests exercise unordered npm and PyPI events, duplicate JSON fields with escaped names, strict trusted configuration, scoped npm aliases and continued requirements with multiple hashes. The CLI suite checks per-ecosystem counters in complete, partial and skipped scans. A partial scan must keep the npm policy failure when PyPI coverage is missing.

- **M2** — Build tiny OSV ZIPs and databases locally. Test import/export equivalence, invalid overrides, schema mismatch and digest failure. Cover normalization, explicit versions, introduced, fixed and last_affected boundaries, multiple intervals, prereleases, aliases, withdrawn records, multiple advisories, unknown severity and unsupported ranges. Assert source locations and coverage gaps.
- **M3** — Inject a recording HTTP transport and fake clock. Reject unexpected requests. Compare request sets for dissimilar targets. Assert zero requests for help, version, offline, skipped CVE, overrides, second scans and stale valid caches. Test refresh conflicts, redirects, timeouts, cancellation, oversized archives, concurrent writers, interrupted replacement and rollback. Compare the prior database digest after failure.
- **M4** — Track known false positives and false negatives per rule. Test linked and unrelated skills, explicit shared references, policy allowlists, malformed YAML and bounded decoding. Verify co-occurrence never produces a claim of proven transfer.
- **M5** — Parse SARIF, check HTML escaping with hostile strings and compare report semantics. Test baseline additions, removals, edits and unreadable files. Fuzz parsers with bounded synthetic seeds. Benchmark small and limit-sized trees with allocation counts.

Run native tests on Windows, Linux and macOS with read-only CI permissions. Record platform-specific skips with reasons. Run `go test -race ./...` separately on supported CGO-enabled runners. Cross-build amd64 and arm64 for all three systems with CGO disabled and verify checksums. Track native execution separately from compilation.
