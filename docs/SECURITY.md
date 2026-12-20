# Security and privacy

- Use authorized GitHub organization access with least-privilege, read-only permissions.
- Never modifies repository source code, pushes commits, creates issues, pull requests or branches, or changes organization/repository settings.
- GitHub tokens are not exposed: removed from every child process environment (GITHUB_TOKEN, GH_TOKEN, GITHUB_AUTH_TOKEN, SCM_TOKEN, GITHUB_PAT) and passed only to a scanner that declares it needs one (Scorecard, Legitify).
- Secrets are never printed in reports or logs. Secret findings always carry `[REDACTED]`; free text passes `Protect-Text`; TruffleHog raw output is never persisted.
- No repository content is sent to third-party scanning services. No telemetry (`--metrics=off` for Semgrep). Advisory scanners send package names/versions only, and can be disabled (`-NoAdvisoryNetwork`).
- Results stay in the local output directory unless you export them.
- Downloaded repository content is untrusted: hooks disabled, symlinks off, `.git` removed from scan copies, argument arrays instead of shell strings.
- Archived repositories are read-only and handled like any other.
- Host auditing requires explicit authorization.
- No exploitation or destructive testing.
- CSV cells starting with `= + - @` are neutralized against spreadsheet formula injection.

Known limitations: Windows `.cmd` shims have a quoting limitation in the process runner; Legitify needs an elevated token; none of this code has been executed, so treat the guarantees as design intent until `Test-W3palsAuditor.ps1` and a trial run on a small organization confirm them.

Report vulnerabilities in this project privately to the repository owner.
