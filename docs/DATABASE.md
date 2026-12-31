# Offline advisory database

SkillVigil 0.3.0 performs analysis against a local database. You can provision it from OSV, import local ZIPs containing [OSV records](https://ossf.github.io/osv-schema/) or select a portable image. Scan results depend on the contents and age of the snapshots.

## First use and updates

A CVE-enabled scan provisions a missing managed cache before reading target contents, even for a directory with no dependencies. It fetches npm, PyPI, Go, crates.io, Maven, NuGet, RubyGems and Packagist in that order because these are the implemented ecosystems. Every request is a GET to `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip`. No scan-derived data goes into a request. The updater rejects redirects, does not use environment proxies and makes at most three attempts per archive for transient errors. Each request has a five-minute timeout. The update context expires after 45 minutes.

The updater streams one bounded archive at a time to the cache filesystem. It reports attempts, progress at 8 MiB intervals and received sizes on stderr. The same ZIP limits and validation apply to local and downloaded archives. The staged bbolt database must pass checksum, page, index and ecosystem checks before replacement. Keep free space for the previous image, a new image and one compressed archive.

Imports and downloads share an OS-level writer lock on `osv.db.lock`. A second first-use scan waits and rechecks for a completed database. The lock file may remain when idle. The OS releases its lock on process exit. Normal cancellation and errors clean up temporary files. After a hard kill, abandoned `osv.db.tmp-*` files are ignored. The next eligible scan retries if no managed image exists. If the last good image still exists, it remains selected.

Use `skillvigil db update` or `skillvigil scan PATH --update-db` to refresh all eight ecosystems. This replaces local imports in the managed image, so export any data you need to keep. The scanner never refreshes for age alone. Per ecosystem, JSON reports `source`, `snapshot_utc` (latest advisory modification), `imported_utc`, `age_days` (whole days), `stale` (over 168 hours), archive digest and counts. An old snapshot can warn immediately after import or refresh.

## Using a database

```sh
skillvigil db status --format json
skillvigil db import npm.zip --ecosystem npm
skillvigil db import pypi.zip --ecosystem PyPI
skillvigil db verify
skillvigil db export portable.db
skillvigil scan ./skills --offline --db portable.db --format json
```

A ZIP import replaces the selected ecosystem and retains the other verified indexes. A database import such as `skillvigil db import portable.db` replaces **all** managed ecosystems. Back up existing data with export before replacement. Export requires a new destination on a filesystem supporting hard links. The resulting file is independent of the managed cache. Transfer it like any other local file.

`db status` shows the selected path, storage schema, SHA-256 digest and ecosystem metadata. A missing default cache reports `missing`. `db verify` also checks bbolt page consistency, index keys, stored records, counts and coverage. Invalid databases and failed database commands exit 2. Recover a damaged cache with an explicit update or a known-good portable image.

## Database selection

The first available setting wins.

1. `--db FILE`
2. `SKILLVIGIL_DB_PATH`
3. `--config FILE` naming an explicitly trusted JSON file outside the target
4. `os.UserCacheDir()/skillvigil/db/osv.db`

The managed directory normally starts at %LocalAppData% on Windows, $XDG_CACHE_HOME or ~/.cache on Linux, and ~/Library/Caches on macOS. The trusted configuration format is `{"db_path":"snapshots/portable.db"}`. Relative paths in this file resolve beside the configuration file. The file must be at most 64 KiB and contain only one field, `db_path`. Duplicate or unknown fields fail validation. SkillVigil never searches the target for configuration.

Overrides are read-only and fully verified. Invalid overrides exit 2 without fallback. Clear any override before importing. Keep advisory files outside the scan target. `--skip-cve` bypasses database access, including the environment override. Do not combine it with explicit database flags.

## Reproduce the synthetic example

The sample records contain invented advisories. Never use them to evaluate real software. Run this PowerShell example from the repository root after building the executable. It isolates the cache in a newly created directory and restores the shell environment afterward.

```powershell
$previousCache = $env:LOCALAPPDATA
$previousDB = $env:SKILLVIGIL_DB_PATH
$demo = New-Item -ItemType Directory -Path (Join-Path $PWD ("bin/demo-" + [guid]::NewGuid()))
try {
    $env:LOCALAPPDATA = $demo.FullName
    $env:SKILLVIGIL_DB_PATH = ""
    foreach ($eco in "npm", "PyPI") {
        $archive = Join-Path $demo.FullName "$eco.zip"
        Compress-Archive -LiteralPath "testdata/osv/$eco/example.json" -DestinationPath $archive
        .\bin\skillvigil.exe db import $archive --ecosystem $eco
        if ($LASTEXITCODE) { throw "Import failed" }
    }
    $copy = Join-Path $demo.FullName "synthetic.db"
    .\bin\skillvigil.exe db export $copy
    .\bin\skillvigil.exe db verify --db $copy
    .\bin\skillvigil.exe scan testdata/dependencies --db $copy --offline
} finally {
    $env:LOCALAPPDATA = $previousCache
    $env:SKILLVIGIL_DB_PATH = $previousDB
}
```

The expected result is two package matches and exit 1. The npm finding on line 7 is high severity and has a fix at 1.1.0. The declared PyPI pin on line 2 has unknown severity. The same exercise runs inside the cross-platform Go test suite.

## Supported evidence

Use the exact ecosystem names in the first column for ZIP imports.

| Ecosystem | Dependency evidence | Interpretation |
| --- | --- | --- |
| npm | package-lock.json and npm-shrinkwrap.json v2/v3 packages entries | Resolved versions, including nested packages, scopes and aliases with a name |
| npm | package.json dependencies, devDependencies, optionalDependencies, peerDependencies | Exact declared versions, including aliases such as `npm:@scope/lib@1.2.3` |
| PyPI | requirements*.txt and requirements*.in | Exact declared == pins, including extras, trailing comments, backslash continuations and repeated pip --hash options |
| Go | go.mod require directives | Declared versions. Replacements or exclusions raise a gap. Checksums in go.sum cannot establish installed versions. |
| crates.io | Cargo.lock with standard crates.io registry sources | Resolved versions in conventional package tables. Local workspace entries have no registry source. |
| Maven | pom.xml dependency elements | Declared literal groupId, artifactId and version. No property or parent resolution. |
| NuGet | packages.config | Declared package IDs and versions |
| RubyGems | Gemfile.lock specs | Resolved versions in conventional lockfile layout |
| Packagist | composer.lock packages and packages-dev | Resolved versions |

Dependency parsers do not install packages, follow includes, evaluate environment markers or resolve constraints. Each file is assessed independently. An unresolved manifest can cause incomplete coverage even alongside a supported lockfile. Other recognized formats, unsupported ranges, local links, invalid versions, and missing ecosystems produce coverage gaps. Filenames outside the recognition list are outside dependency coverage. Each parser admits up to 50,000 coordinates per file.

## Matching and interpretation

For npm aliases, the scanner looks up the underlying package. For a continued PyPI requirement, it reports the first physical line. SHA-256, SHA-384 and SHA-512 pip hash options are ignored for version matching. SkillVigil does not fetch distributions or verify their hashes.

The matcher sorts OSV events by ecosystem version before pairing bounds. The [OSV event specification](https://ossf.github.io/osv-schema/#affectedrangesevents-fields) permits events to arrive out of order. Mixed fixed and last_affected endpoints within one range produce a coverage gap.

Package names are normalized per ecosystem. PyPI runs of dots, hyphens and underscores collapse to a hyphen. Version ordering uses the corresponding deps.dev semantic version system. The matcher compares explicit versions and ECOSYSTEM ranges. SEMVER ranges are supported for npm, Go, crates.io and Packagist. An introduction of 0 starts at the beginning of the version history. Introduced and last_affected bounds include the stated version. Fixed bounds exclude it. Multiple ordered intervals and open-ended introductions are supported. Unsupported GIT ranges, limit events and invalid event sequences leave a gap. Positive evidence from supported parts is retained.

Withdrawn records are omitted. Matching advisories that share IDs or aliases merge transitively at the package location. Findings preserve IDs, CVEs, matching fixes, dependency coordinates, version kind and original source location. SV-CVE-001 describes a package match. It cannot establish installation or runtime reachability.

Severity uses the highest recognized database-specific label or score, including local CVSS 2, 3.0, 3.1 and 4.0 vector scoring. Unknown severity remains visible and does not meet any numeric severity threshold. Review these findings separately. `counts.packages_checked` counts fully evaluated coordinates, including repetitions. `coverage.cve.checked` counts dependency files completed without gaps. Required gaps take precedence over a threshold failure and return 3. The policy decision still records BLOCK when applicable.

## Storage and validation

OSV JSON with duplicate object keys is rejected before indexing, including fields repeated through JSON escapes. A failed replacement leaves the previous database intact.

- Each ZIP must contain UTF-8 JSON records, one per .json entry. Directory entries are ignored. No archive path is extracted. Limits include 1 GiB compressed, 2 GiB expanded, 250,000 entries, 8 MiB per record and a 3 GiB index value budget per ecosystem. Large index expansions can also exceed the transaction budget.
- The importer validates the subset needed for matching, including ID, modified timestamp, affected coordinates, version or range evidence and event shape. When supplied, schema_version must be 1.x.y. Duplicate IDs, an empty active index and records outside the selected ecosystem fail import. This is not a general OSV schema validator.
- Storage schema 1 uses 4 KiB bbolt pages. An ecosystem bucket maps normalized package name, a zero separator and advisory ID to the matching subset of the record. A metadata bucket tracks coverage, source, original ZIP digest, latest OSV modification time in UTC and local import time in UTC. The latest modification time is a proxy for snapshot age, not a publication guarantee.
- Each database ends in a version marker and SHA-256 checksum of the bbolt image preceding the trailer. The displayed database digest covers that image. The per-ecosystem digest covers the original ZIP. Every open validates the image before mapping it. Staging and verification occur beside the destination before replacement. A failed validation leaves the previous database intact.
- Checksums detect accidental corruption. They cannot authenticate the publisher. Use only trusted databases and archives. The database contains no scan targets, private source excerpts or scan results.
