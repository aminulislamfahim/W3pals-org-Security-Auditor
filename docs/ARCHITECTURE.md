# Architecture

## Workflow
```mermaid
flowchart TD
  A[Start] --> B[Ask organization]
  B --> C[List repositories via gh]
  C --> D{Scope}
  D -->|active / all / archived / custom| E[Select audit profile]
  E --> F[Mirror each repository read-only]
  F --> G[Detect technologies with evidence]
  G --> H[Resolve scanners and check availability]
  H --> I[Confirmation screen]
  I -->|no| X[Exit, nothing scanned]
  I -->|yes| J[Per repository: run scanners in isolation]
  J --> K[Normalize and redact findings]
  K --> L[Write JSON / CSV / HTML reports]
```

## Components
```mermaid
flowchart LR
  S[scripts/*.ps1] --> L[src/Load.ps1]
  L --> Core[Core: config, registry, selection, process, engine]
  L --> Det[Detection: Detect-*]
  L --> Aud[Auditors: parsers per category]
  L --> Rep[Reporting: normalize, export]
  L --> Ins[Installation: catalog, install, update, licence test]
  Core --> Cfg[(config/*.json)]
  Ins --> Cfg
```

## Scanner status decision
```mermaid
flowchart TD
  S[Selected scanner] --> T{technology detected?}
  T -->|no| NA[not_applicable]
  T -->|yes| I{installed?}
  I -->|no| NI[not_installed]
  I -->|yes| P{allowed by privacy / toolchain settings?}
  P -->|no| SK[skipped]
  P -->|yes| R[run]
  R --> TO{timeout?} -->|yes| TM[timed_out]
  TO -->|no| X{exit code}
  X -->|unexpected| F[failed]
  X -->|0| OK[success]
  X -->|finding code| FN{findings parsed?}
  FN -->|yes| SF[success_with_findings]
  FN -->|no| F
```

## Licence gate
```mermaid
flowchart LR
  C[scanner-registry.json] --> G{excluded? licence record present, included, local, free?}
  G -->|yes to all| U[usable]
  G -->|otherwise| R[refused, never run]
```

## Design notes
- Data-driven: scanner command lines, run modes and exit-code meanings live in `config/scanner-registry.json`. Adding a scanner means a registry entry, a licence record and a parser.
- Repositories are read through a bare mirror (`gh repo clone -- --mirror`); scanners run on a shallow, hook-free checkout derived from the mirror, deleted afterwards. Repository content is treated as untrusted.
- Child processes run without GitHub token variables; a token is passed only where a scanner declares `tokenEnv`.
- Technology detection is evidence-based: a framework with only weak evidence is dropped.
