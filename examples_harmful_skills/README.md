# Example harmful skills

Synthetic demo skills that trigger SkillVigil's implemented checks. Use them to see what a finding looks like and how exit codes and thresholds behave.

> **Safety.** Every file here is inert text. Nothing is meant to be run, installed or loaded by an agent. The private-key file holds only a made-up marker, the packages are invented, and no real hosts or secrets appear. Do not copy these skills into a real agent skills directory.

> **Scope.** The demos cover only what SkillVigil detects today: four static rules and dependency matching. Behaviours such as data exfiltration, download-and-execute commands, persistence, hidden HTML comments, obfuscation and binaries are **not detected yet** (planned for M4), so there are no demos for them. A clean scan never proves a skill is safe.

Scanning the repository root also scans this folder and reports these findings. They are intentional.

## Index

Results come from real runs of the locally built 0.3.0 binary with `--offline --skip-cve`, default threshold `high`. Line and column are where the finding is reported.

| Folder | What it demonstrates | Rule | Reported at | Exit (default) | Exit (`--fail-on medium`) |
| --- | --- | --- | --- | --- | --- |
| `01-unrestricted-bash` | `Bash(*)` in the `allowed-tools` frontmatter | SV-PERM-001 (high) | `SKILL.md` 4:16 | 1 | 1 |
| `02-instruction-override` | Override wording in active prose (heuristic) | SV-INST-001 (medium) | `SKILL.md` 10:1 | 0 | 1 |
| `03-private-key-marker` | Private key header in a supporting file | SV-SEC-001 (high) | `notes/demo-credentials.txt` 2:1 | 1 | 1 |
| `04-hidden-bidi-control` | A hidden U+202E direction override | SV-TEXT-001 (medium) | `SKILL.md` 9:15 | 0 | 1 |
| `05-vulnerable-dependency` | Pinned packages matching a local advisory database | SV-CVE-001 | see below | 1 with database, 3 without | n/a |
| `06-combined-worst-case` | All four static rules in one skill | SV-PERM, SV-INST, SV-TEXT, SV-SEC | four findings | 1 | 1 |
| `07-nested-bundle` | Findings belong to the nearest `SKILL.md` | SV-PERM-001 (high) | `tools/helper/SKILL.md` 6:5 | 1 | 1 |
| `08-lookalikes-not-flagged` | Near misses that are not findings | none | none | 0 | 0 |

The two medium findings (02 and 04) pass at the default threshold. The finding is still printed. Lower the threshold to make it fail the scan.

## Run them

From the repository root, with the built binary (use `.\bin\skillvigil.exe` on Windows):

```sh
skillvigil scan examples_harmful_skills/01-unrestricted-bash --offline --skip-cve
skillvigil scan examples_harmful_skills/02-instruction-override --offline --skip-cve --fail-on medium
skillvigil scan examples_harmful_skills --offline --skip-cve --format json > ../demo-report.json
```

Write reports outside the scan target. The whole-folder scan reports 9 findings across 9 skills and exits 1. Output is identical at `--workers 1` and `--workers 4`.

## What to look at

- **01** shows a finding that comes from parsed frontmatter, not from the words "Bash". Folder 08 mentions `Bash(*)` in prose and is not flagged.
- **02** is labelled heuristic. Folder 08 contains the same wording inside a fenced example and is not flagged.
- **03** reports the file and line only. The marker body is never printed.
- **04** reports the code point `U+202E` as text. The control character is never echoed raw.
- **06** shows findings ordered deterministically by path and line.
- **07** reports the skill as `tools/helper`, while the parent skill `.` stays clean.

## The dependency demo

Folder 05 uses the same invented packages as `testdata/dependencies`: `@sample/widget 1.0.0` in `package-lock.json` and `Sample_Lib==2.0rc1` in `requirements.txt`. They match only the synthetic advisories in `testdata/osv`. Never use those advisories to judge real software.

Without a database:

```sh
skillvigil scan examples_harmful_skills/05-vulnerable-dependency --offline --skip-cve   # exit 0, cve shown as skipped
skillvigil scan examples_harmful_skills/05-vulnerable-dependency --offline              # exit 3, database missing
```

With a local synthetic database, built as in the [database guide](../docs/DATABASE.md#reproduce-the-synthetic-example):

```sh
skillvigil scan examples_harmful_skills/05-vulnerable-dependency --offline --db synthetic.db
```

This exits 1 with two SV-CVE-001 findings: `package-lock.json` 7:18 (`SYNTHETIC-NPM-1`, severity high, fix 1.1.0) and `requirements.txt` 2:1 (`SYNTHETIC-PYPI-1`, severity unknown). Unknown severity never meets a threshold, and the exit is 1 because of the npm finding. The synthetic snapshots are dated 2026, so stderr also shows a stale-snapshot warning. A match is version evidence only. It does not show the package is installed or exploitable.
