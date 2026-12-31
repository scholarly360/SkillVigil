# Implementation plan

Implement in order, one milestone at a time. Each milestone must preserve earlier commands, add tests with behavior and record results and limitations in [STATUS.md](../STATUS.md). Use [SPEC.md](../SPEC.md) as the acceptance contract and [TESTING.md](TESTING.md) for verification. M1 through M3 are implemented. M4 and M5 remain pending.

## M1 · Local CLI and deterministic inspection

1. Keep the existing module. Add a thin command, trusted options, embedded rule metadata, help, version and rules list.
2. Build rooted inventory, ownership, bounded parsing and cancellable workers. Report exclusions and partial coverage. No downloader.
3. Implement the four rules below, a single collector, threshold evaluation and schema v1 text and JSON output.

| ID | Severity | Evidence and precision requirement |
| --- | --- | --- |
| SV-PERM-001 | High | Unrestricted Bash(*) in parsed allowed-tools metadata. Exclude quoted prose. |
| SV-INST-001 | Medium | Heuristic instruction override in active Markdown. Separate fenced examples. |
| SV-SEC-001 | High | Private key indicator. Test synthetic markers and redact all evidence. |
| SV-TEXT-001 | Medium | Unexpected bidirectional override. Identify code point and original position. |

**Exit gate** — Both fixture commands meet the [CLI contract](CLI.md), worker counts produce identical ordered findings and required unavailable CVE checks remain visible.

## M2 · Reusable offline advisory database

1. Review and pin bbolt and ecosystem comparison libraries. Define versioned schema, package indexes, provenance, UTC dates, digest and coverage. Implement local ZIP ingestion by ecosystem, status, verify, import and export.
2. Parse package-lock.json v2/v3 and exact PyPI requirements pins. Separate declared and resolved versions. Add Go modules, Cargo, Maven, NuGet, RubyGems and Packagist incrementally with individual coverage tests. Never infer installation from go.sum alone.
3. Normalize names and compare explicit versions and supported [OSV ranges](https://ossf.github.io/osv-schema/). Ignore withdrawn entries. Merge aliases while preserving OSV IDs, CVEs, fixes and locations.

**Exit gate** — Portable synthetic databases round-trip offline. Overrides stay read-only. Unresolved versions, unsupported ranges and missing ecosystems surface as gaps. Package matches make no reachability claim.

## M3 · First-use provisioning and explicit refresh

Implement the [CLI eligibility rules](CLI.md) and [updater safeguards](SECURITY_MODEL.md). Publish the fixed supported ecosystem list with the milestone. Add stale warnings and explicit repair guidance.

**Exit gate** — Injected transports verify request counts and destinations. Concurrent bootstrap produces one valid snapshot. Interruptions and validation failures preserve the previous database. Reuse and offline paths make zero requests.

## M4 · Agent formats, policy and correlation

- Publish a parser matrix covering SKILL.md, AGENTS.md, CLAUDE.md, GEMINI.md, Cursor, Copilot, Windsurf, MCP settings, hooks and generic trees. Document YAML, JSON, TOML and Markdown depth and size limits.
- Inspect scripts with Go and shell AST parsers where available. Label lexical checks. Cover permissions, secrets, destinations, dependency hygiene, hidden text, bounded obfuscation indicators, persistence and unexpected PE, ELF and Mach-O files.
- Join observations through scoped references. Add trusted YAML policy, allowlists, rule selection, explanation and inspection commands.

**Exit gate** — Demonstrate positive and negative cases per rule, isolation of unrelated skills, safe malformed-policy failure and independent PASS, REVIEW, BLOCK and completeness reporting.

## M5 · Reports, baselines and release

Add file output, SARIF 2.1.0, escaped self-contained HTML and external SHA-256 baselines showing additions, changes and removals. Add parser fuzzing, benchmarks and read-only GitHub Actions jobs. Document installation, cache locations, policy schema, examples, privacy, exit codes and limitations.

**Exit gate** — Test native Windows, Linux and macOS, record untested combinations, run separate race jobs and cross-build six CGO-disabled binaries with checksums. Verify artifacts locally without automatic publishing.
