# Security model

SkillVigil will review untrusted files before an agent uses them. Its output helps a reviewer decide what to inspect. A clean result cannot establish that a skill is safe to run.

## Trust boundaries

| Boundary | Threat | Planned control |
| --- | --- | --- |
| Operator → CLI | A target changes its own scan settings | Accept explicit trusted inputs only. Never auto-load target configuration, policy or baselines. Keep databases, outputs and baselines outside the target. |
| Target → filesystem reader | Path escape, cycles, special devices, resource exhaustion | Use `os.Root` with separate no-link checks. Skip and count symlinks, junctions and special files. Report excluded .git metadata. |
| Bytes → parser | Malformed data, pathological nesting, embedded instructions | Bound reads, nesting and decoding. Treat instructions as data. Never execute scripts, hooks, package installs, expressions or deobfuscators. |
| Worker → collector | Cross-skill attribution or leaked secrets | Keep scoped facts and safe location references. Require explicit links to shared files. Never retain raw evidence in findings. |
| OSV or local import → cache | Malicious archives, corruption, interrupted writes | Validate bounded streams and schema before replacing a known-good snapshot. Open analysis handles read-only. |
| Report → human or tool | Terminal injection, HTML execution, sensitive diagnostics | Escape controls and format-specific content, sanitize errors and use safe reasons. Never print source excerpts or raw secret values. |

## Filesystem and coverage

Default budgets are 30 levels, 10 MiB per file, 500 MiB total and 50,000 entries. Count hidden and nested content. Enforce bounds during reads even if sizes change. Root confinement alone can follow an in-root link. Require platform-specific verification of link rejection at open time, including Windows reparse points. Fail closed on uncertain entries and report the gap. A live tree may change during inspection. Prefer a stable local copy when reproducibility matters.

Record exclusions, permission failures, unsupported inputs and parser limits distinctly. Missing required coverage must remain visible alongside policy failures. Explicitly skipped checks provide no assurance. Relative paths and package identifiers may themselves be sensitive, so protect exported reports.

## Network and supply chain

Local imports and updater downloads share the same staging and verification path. Database reads validate a checksum before bbolt maps the file. Explicit overrides and staged images also undergo page and index checks. Use a trusted source for database images since the embedded digest cannot prove authorship. OSV ZIP entries are read as bounded streams and never extracted. Configuration files require an explicit path outside the scan target. See [database limits](DATABASE.md).

The analysis path has no network client, telemetry, LLM, subprocess scanner or dynamic plugin. Use local targets and storage. OS-level access to remote mounts is outside the HTTP boundary. Development may fetch pinned, reviewed Go modules separately from scans.

Only the updater requests `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip` for first use or explicit refresh. It receives a managed cache path, a refresh flag, context and progress writer. It requests all eight supported ecosystems before discovery, rejects redirects and disables environment proxies. No files, package lists, hashes, secrets or results are transmitted. The service can observe network metadata such as client address and request time. Use `--offline` for strict local operation.

Limit compressed bytes, entry counts and expanded bytes while streaming. Avoid extracting archive paths. Serialize writers across processes, recheck state under lock, stage on the same filesystem and validate records, schema, digest and coverage before platform-safe replacement. Preserve the last good database on failure. Record source, UTC snapshot dates and age. Local digests detect corruption. They cannot authenticate the publisher or protect against a malicious local administrator.

## Interpretation

Declared permissions can differ from effective host permissions. Instruction heuristics can miss disguised text or flag benign examples. File access and network references together warrant review but cannot prove transfer. Advisory matches describe package versions and cannot establish runtime reachability. Stale snapshots and unsupported ranges limit coverage. See [testing](TESTING.md) for how these boundaries will be checked.
