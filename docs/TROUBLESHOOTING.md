# Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `gh` not authenticated | `gh auth login`, then re-run. |
| Scanner shows `not_installed` | Run `Install-W3palsAuditor.ps1 -Id <tool>` or install it yourself and put it on `PATH`. |
| Scanner shows `failed` with a parse reason | The parser did not match the tool's output (parsers not captured from real runs are documentation-based). Open the scanner's log under `logs/`. |
| `timed_out` | Raise `timeoutSeconds` for that scanner in `config/scanner-registry.json`. |
| Scanner `skipped` | Advisory network disabled, or build-toolchain scanner not enabled in `config/settings.json`. |
| Legitify `failed` | Its parser is not implemented, by design. |
| Windows `.cmd` tool fails | Known quoting limitation; use the native executable. |
| Script fails to parse | The code was never executed by its author. Please report the line. |
