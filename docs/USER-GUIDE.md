# User guide

## Interactive run
`./scripts/Invoke-W3palsAudit.ps1` walks through the steps shown in [ARCHITECTURE.md](ARCHITECTURE.md).

## Non-interactive
```powershell
./scripts/Invoke-W3palsAudit.ps1 -Org my-org -Scope Active -Profile standard -NonInteractive -Yes
./scripts/Invoke-W3palsAudit.ps1 -Org my-org -Scope Custom -Repository api,web -Profile secret -NonInteractive -Yes
./scripts/Invoke-W3palsAudit.ps1 -PlanFile ./my-plan.json -Yes
./scripts/Invoke-W3palsAudit.ps1 -ListScanners
```
Other switches: `-NoAdvisoryNetwork` (skip scanners that look up advisories online), `-SkipUpdate` (reuse existing mirrors), `-OutputDir`, `-Limit`.
Exit codes: 0 complete, 2 at least one repository incomplete, 1 error.

## Choosing audits per repository
A plan file gives each repository its own profile or scanner list. Example: `config/audit-plan.example.json`. Without one, the chosen profile applies to all selected repositories, and each scanner runs only where its technology is detected.

## What "archive" means
GitHub lets an owner archive a repository. An archived repository is **read-only**: no pushes, issues or pull requests. It is still readable, so it can still hold vulnerable dependencies or leaked secrets. This tool treats archived repositories the same way as all others: it only reads them. Scope "Active" skips them; "All" or "Archived" includes them.

(Not to be confused with `git archive`, a git command that exports a snapshot to a tarball. This tool does not use it.)

## Profiles
| Profile | Runs |
|---|---|
| standard | dependencies, secrets, SAST |
| full | every category, including infrastructure |
| dependency / secret / source-code / infrastructure | one category |
| github-posture | OpenSSF Scorecard, Legitify (organization level) |
| custom | scanners you name |

## Statuses
`success`, `success_with_findings`, `not_applicable`, `not_installed`, `skipped`, `failed`, `timed_out`. A repository is `incomplete` if any scanner failed, timed out, or was not installed. A missing scanner is never "clean" and a failed scan is never a successful assessment.

## Reports
`~/w3pals-audit/<org>/reports/YYYY-MM-DD_HH-mm-ss/`
```
organization-summary.json / .csv
consolidated/  all-findings.json|csv  module-status.csv  repository-status.csv  security-audit-report.html
repositories/<org>_<repo>/  summary.json|csv  and one folder per scanner with report.json + report.csv
logs/  metadata/
```
Findings use 27 normalized fields. Unavailable values are `null`; CVE, CWE, CVSS and fixed versions are never invented.

## Gitleaks JSON
Gitleaks writes a JSON array of leaks (RuleID, Description, File, StartLine, EndLine, Commit, Author, Date, Fingerprint, Secret, Match). Run with `--redact`, the secret is masked, and this tool never reads `Secret` or `Match`. Schema: `docs/schemas/gitleaks-report.schema.json`.
