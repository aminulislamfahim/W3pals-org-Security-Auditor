# Audit modules

| Category | Scanners | Notes |
|---|---|---|
| Dependencies | OSV-Scanner, Trivy (vuln), Grype, npm/pnpm/Yarn audit, pip-audit, cargo-audit, govulncheck, Composer audit, bundler-audit | Advisory lookups send package names and versions only. govulncheck needs a Go toolchain and is off by default (`execution.allowBuildToolchainScanners`). |
| Secrets | Gitleaks, TruffleHog, detect-secrets | Redacted, no live verification, secret values never written. |
| SAST | Semgrep CE (own rules), Bandit, Ruff, ESLint security plugins, PMD, SpotBugs | SpotBugs and PMD need Java; SpotBugs needs compiled classes. |
| Infrastructure | Checkov, Trivy (config), KICS | Terraform, Kubernetes, Dockerfile, CloudFormation. |
| GitHub posture | OpenSSF Scorecard, Legitify | Organization/repo settings via API; read-only. |
| Built-in | w3pals-node-hygiene, w3pals-nextjs-config | Simple manifest checks (from the classic tool). |
| Host (separate) | Lynis | Needs root and `I AUTHORIZE HOST AUDIT`. Never part of the org audit. |

See [SCANNER-MATRIX.md](SCANNER-MATRIX.md) for which technologies trigger which scanner.
