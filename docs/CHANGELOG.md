# Changelog

## 2.0.0 (unreleased, 2026-12-20)
- Project name is now W3pals Org Security Auditor (folder W3pals-org-Security-Auditor); scripts, functions, config paths and built-in rule IDs renamed to match. Beginner README rewritten.
- Earlier working name: ZMC Organization Security Auditor.
- Renamed to W3pals Org Security Auditor.
- Added data-driven scanner registry (27 scanners), licence records (26) and exclusion list (16); licence gate.
- Added technology detection, audit profiles, per-repository plans, normalized 27-field findings, JSON/CSV/HTML reports.
- Added tool installer/updater, self-test, Lynis host-audit script.
- Kept the classic `Invoke-OrgAudit.ps1` flow (pnpm, Gitleaks, Node.js, Next.js).
- Not done: Legitify parser; all PowerShell and Pester tests unexecuted.
