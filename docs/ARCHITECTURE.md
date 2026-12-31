# Proposed architecture

M1 implements discovery, parsing, checks, aggregation and reporting. The engine owns threshold policy and the report model. M2 adds the [local advisory database](DATABASE.md). M3 provisions a missing managed database before discovery and supports explicit refresh. The CLI injects the opened database through the checks.Matcher interface. The diagrams include future components for M4 and later. See [current verification](../STATUS.md).

[Engineering contract](../SPEC.md) · [Milestones](IMPLEMENTATION_PLAN.md) · [Trust boundaries](SECURITY_MODEL.md)

The module is `github.com/scholarly360/SkillVigil`. The design separates preparation, local analysis and presentation. Arrows show calls or data flow. Package names are proposals. Create each package only when it has working behavior and tests.

```mermaid
flowchart LR
  Main[cmd/skillvigil] --> CLI[cli]
  CLI --> Engine[engine.Run]
  CLI -->|local import or export| DB
  CLI --> Update[updater]
  OSV[OSV snapshots] -->|HTTPS only in M3| Update
  Update -->|validated import| DB[advisory]
  DB -->|read-only matcher| Engine
  Target[Untrusted tree] --> Discover[discovery]
  Engine --> Discover
  Discover -->|inventory and bounded reads| Parse[artifact]
  Parse -->|immutable artifacts| Rules[checks]
  Parse --> Dep[dependency]
  Dep -->|package facts| Match[dependency check]
  DB --> Match
  Rules --> Collect[engine collector]
  Match --> Collect
  Collect --> Corr[correlation]
  Corr --> Policy[policy]
  Policy --> Report[report]
  Report --> CLI
```

## Package ownership

All short names below live under `internal/`. The command is the only public entry point.

| Package | Responsibility and handoff |
| --- | --- |
| `cmd/skillvigil` | Supply process arguments, streams and cancellation to the CLI. Exit once with its code. |
| `cli` | Validate flags and trusted settings, resolve database mode, wire services and call `engine.Run(ctx, options)`. Route diagnostics and map the outcome to an exit code. |
| `model` | Define shared value types for inventory entries, artifacts, locations, observations, findings, coverage and the versioned report. No I/O. |
| `discovery` | Own rooted traversal, link rejection, budgets, ownership and bounded reads. Return omissions alongside inventory. |
| `artifact` | Classify bytes by name, extension and signature. Parse once into facts with original locations. Retain parse limitations. |
| `checks` | Register compiled scanners and embedded rule descriptions. Dispatch supported checks, including a dependency check with an injected matcher. |
| `engine` | Coordinate bounded work, cancellation and a single collector. Merge results, finalize coverage and return the evaluated report. |
| `policy` | Apply threshold and later trusted policy to findings. Keep the decision independent of completeness. |
| `report` | Encode the same evaluated model as text or JSON, later SARIF and HTML. Own output escaping. |
| `advisory` (M2) | Validate local imports, manage versioned bbolt indexes and provide immutable snapshot lookups with ecosystem-specific comparison. |
| `dependency` (M2) | Parse bounded dependency files into declared or resolved package versions, source locations and coverage gaps. |
| `updater` (M3) | Own HTTP, fixed snapshot requests, retries, timeouts and progress. Supply a download function to advisory.Refresh without accepting target data. |
| `correlation` (M4) | Join scoped observations through explicit file references and return derived findings to the collector before policy. |
| `baseline` (M5) | Hash bounded input during reads and compare with a trusted external manifest. Surface missing coverage separately from removals. |

## Scan sequence

```mermaid
sequenceDiagram
  actor User
  participant C as CLI
  participant U as Updater
  participant D as Advisory store
  participant E as Engine
  participant R as Rooted discovery
  participant W as Parser and checks
  participant P as Policy
  User->>C: scan PATH and trusted flags
  C->>C: Validate options before any network access
  opt M2+ and CVE enabled
    C->>D: Resolve settings and check for managed cache
    opt M3 eligible bootstrap or explicit refresh
      C->>U: Provision fixed ecosystem set
      U->>D: Acquire writer lock and recheck bootstrap eligibility
      loop Fixed ecosystems when eligible
        D->>U: Request one archive by ecosystem
        U-->>D: Stream bounded ZIP to staging file
        D->>D: Validate records and build staged index
      end
      D->>D: Seal and verify complete image before replacement
    end
    C->>D: Open selected database read-only
    D-->>C: Matcher and snapshot ages or coverage gap
  end
  C->>E: Run(ctx, options)
  E->>R: Build sorted inventory and assign owners
  loop Bounded worker pool
    W->>R: Read admitted entry within budget
    R-->>W: Bounded bytes or omission
    W->>W: Parse once and run applicable checks
    opt Supported dependency and available matcher
      W->>D: Local lookup
      D-->>W: Matches and limitations
    end
    W-->>E: Findings, observations and coverage
  end
  E->>E: Correlate linked facts, deduplicate and sort
  E->>P: Evaluate findings
  P-->>E: Decision
  E-->>C: Report with independent scan status
  C-->>User: Render report and select exit code
```

## Determinism and extension

Discovery includes hidden files. Assign each entry to the nearest ancestor containing SKILL.md, including its own directory. Keep unowned entries in a shared scope even when no manifest exists. Resolve ownership before scheduling so directory order cannot change scope. Reserve byte budgets in stable relative path order and cap actual reads at the reservation. Report growth or truncation. Release raw bytes after processing and retain only safe facts for later joins.

Each compiled scanner exposes `ID()`, `Supports(Artifact)` and `Scan(context.Context, Artifact) (Result, error)`. A result separates reportable findings from observations used for correlation. Errors mark affected coverage while independent checks continue where safe. Pass configuration by value or immutable references. Workers never write output or mutate global settings. On cancellation, stop scheduling, release handles and drain workers.

Use a composite key of skill, slash path, original location, rule and canonical advisory identity. Merge aliases and fixes before sorting by this key with stable tie breakers. Sort other report collections too. Snapshot age depends on the clock, so compare findings separately from time-dependent metadata.

To add a check, supply a stable ID, applicability, metadata, safe remediation and positive and negative tests. Extend parsing only for missing facts. Keep policy and rendering independent of scanner implementations. No runtime plugins or expression evaluation.
