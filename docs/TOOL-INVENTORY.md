# Tool inventory

Generated from `config/scanner-registry.json` and `config/tool-licenses.json` (licences verified 2026-12-15).
Every tool listed passed the licence gate: open-source licence, runs locally, no paid service required.

## Integration status

| Status | Meaning |
|---|---|
| `fixture-captured` | Real output of the tool was captured on the synthetic fixtures and the parser was written against it. The PowerShell parser itself has not been executed. |
| `documentation-based` | The tool was never run by the author. Command line and parser follow its documentation. Treat as untested. |
| `implemented-unexecuted` | Built-in checks written in PowerShell, never executed. |
| `runner-only-parser-not-implemented` | The scanner can be launched but no parser exists. The result is reported as `failed`, never as clean. |

## Scanners

| ID | Tool | Category | Licence | Network | Integration |
|---|---|---|---|---|---|
| osv-scanner | OSV-Scanner | Dependencies | Apache-2.0 | advisory-lookup | `documentation-based` |
| trivy-vuln | Trivy (dependency vulnerabilities) | Dependencies | Apache-2.0 | advisory-lookup | `documentation-based` |
| grype | Grype | Dependencies | Apache-2.0 | advisory-lookup | `documentation-based` |
| npm-audit | npm audit | Dependencies | Artistic-2.0 | advisory-lookup | `fixture-captured` |
| pnpm-audit | pnpm audit | Dependencies | MIT | advisory-lookup | `documentation-based` |
| yarn-audit | yarn audit (v1) | Dependencies | BSD-2-Clause | advisory-lookup | `documentation-based` |
| pip-audit | pip-audit | Dependencies | Apache-2.0 | advisory-lookup | `fixture-captured` |
| cargo-audit | cargo-audit | Dependencies | Apache-2.0 OR MIT | advisory-lookup | `documentation-based` |
| govulncheck | govulncheck | Dependencies | BSD-3-Clause | advisory-lookup | `documentation-based` |
| composer-audit | Composer audit | Dependencies | MIT | advisory-lookup | `documentation-based` |
| bundler-audit | bundler-audit | Dependencies | GPL-3.0-or-later | advisory-lookup | `documentation-based` |
| gitleaks | Gitleaks | Secrets | MIT | none | `documentation-based` |
| trufflehog | TruffleHog (verification off) | Secrets | AGPL-3.0 | none | `documentation-based` |
| detect-secrets | detect-secrets (verification off) | Secrets | Apache-2.0 | none | `fixture-captured` |
| semgrep | Semgrep CE (own rules only) | SAST | LGPL-2.1-or-later | none | `fixture-captured` |
| bandit | Bandit | SAST | Apache-2.0 | none | `fixture-captured` |
| ruff | Ruff (security rules) | SAST | MIT | none | `fixture-captured` |
| eslint-security | ESLint security plugins | SAST | MIT; Apache-2.0; MPL-2.0 | none | `fixture-captured` |
| pmd | PMD (Java security rules) | SAST | BSD-style | none | `documentation-based` |
| spotbugs | SpotBugs (prebuilt classes only) | SAST | LGPL-2.1 | none | `documentation-based` |
| checkov | Checkov | Infrastructure | Apache-2.0 | none | `fixture-captured` |
| trivy-config | Trivy (misconfiguration) | Infrastructure | Apache-2.0 | none | `documentation-based` |
| kics | KICS | Infrastructure | Apache-2.0 | none | `documentation-based` |
| scorecard | OpenSSF Scorecard | GitHub | Apache-2.0 | github-api | `documentation-based` |
| legitify | Legitify | GitHub | Apache-2.0 | github-api | `runner-only-parser-not-implemented` |
| w3pals-node-hygiene | W3pals Node.js hygiene checks | Dependencies | project (MIT) | none | `implemented-unexecuted` |
| w3pals-nextjs-config | W3pals Next.js config checks | SAST | project (MIT) | none | `implemented-unexecuted` |

Network: `none` = no traffic; `advisory-lookup` = sends package names and versions to a public advisory database (disable with `-NoAdvisoryNetwork`); `github-api` = talks to the GitHub API.

## Separate host module

Lynis (GPL-3.0) is used only by `scripts/Invoke-W3palsHostAudit.ps1`. It audits the local machine, needs root and a typed authorization phrase, and is never part of the organization audit. Integration: documentation-based, parser never run.

## Excluded tools

Never installed, executed or recommended.

| ID | Reason |
|---|---|
| terrascan | Upstream repository archived and reported to have unpatched SSRF vulnerabilities (CVE-2026-47357, CVE-2026-47358) in search results read on 2026-12-15. Use Checkov, KICS or Trivy instead. |
| codeql | The CLI licence restricts use; licensing for scanning private organization code was not verified, and the project policy excludes tools with unclear licensing. |
| semgrep-registry-rules | Semgrep-maintained rules are under the Semgrep Rules License v1.0 (internal business use only, not open source). Only the LGPL engine is used, with locally authored rules. |
| semgrep-cloud | Commercial hosted service. |
| trufflehog-verification | Verification sends discovered secrets to provider APIs. The OSS scanner is used only with --no-verification. |
| gitleaks-action | Requires an organization licence key and contacts a licence service. The CLI is used instead. |
| snyk | Freemium; scanning depends on a hosted service and account. |
| sonarqube | Commercial editions and hosted service; server component required. |
| checkmarx-one | Commercial. Only the separate KICS open-source project is used. |
| github-advanced-security | Paid for private repositories. |
| veracode | Commercial. |
| fortify | Commercial. |
| mend | Commercial. |
| black-duck | Commercial. |
| aikido | Hosted services; repository data would leave the machine. |
| lynis-enterprise | Paid product. Only the GPLv3 Lynis edition is used. |
