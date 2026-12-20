# Licensing policy

Included: genuinely open-source tools that run locally with full functionality and need no paid service.
Excluded: premium, freemium, paid, subscription, trial tools; tools needing paid APIs; tools whose essential function depends on a paid hosted service; tools whose licence is unclear.

Each tool has a record in `config/tool-licenses.json` (name, URL, repository, licence name and URL, local execution, paid services mandatory, functionality without payment, decision, verification date, notes). Exclusions with reasons are in `config/excluded-tools.json`. `Get-ScannerRegistry` refuses any scanner that fails the gate; `Test-AuditToolLicenses` flags records older than 180 days and copyleft licences.

Notable decisions (verified 2026-12-15 by web search and package metadata; re-verify before relying on them):
- Semgrep: the engine (LGPL-2.1) is used with this project's own rules only. The Semgrep registry rules are under the Semgrep Rules License v1.0, which is not open source, so `--config auto` is never used.
- TruffleHog is AGPL-3.0; run with `--no-verification` so no credential is ever tested against a live service.
- Gitleaks (MIT) is included; its GitHub Action needs a licence key for organizations and is excluded.
- Lynis (GPL-3.0) is a separate host module; its enterprise edition is excluded.
- Terrascan is excluded: archived upstream with reported unpatched vulnerabilities.
- CodeQL is excluded: the CLI licence restricts use and licensing for scanning private organization code was not verified.
- Legitify (Apache-2.0) is included but needs an elevated token, which conflicts with strict least privilege; its parser is not implemented.
- KICS: the v2 module page did not show licence text; the Apache-2.0 record rests on repository metadata.

This is a record of research, not legal advice.
