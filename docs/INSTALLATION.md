# Installation

The step-by-step beginner guide lives in the main [README](../README.md):
- **Part 1, Before you install:** PowerShell 7, Git, GitHub CLI, GitHub login.
- **Part 2, Installation:** unzip, open PowerShell, check and install scanners, run the self-test.

## Quick reference
```powershell
./scripts/Install-W3palsAuditor.ps1 -CheckOnly
./scripts/Install-W3palsAuditor.ps1 -Category Secrets      # also: Dependencies, SAST, Infrastructure, GitHub
./scripts/Install-W3palsAuditor.ps1 -Id gitleaks,trivy
./scripts/Install-W3palsAuditor.ps1 -All
./scripts/Update-W3palsAuditor.ps1 -All
./scripts/Test-W3palsAuditor.ps1
```

How the installer works: package managers (pip, npm, go, cargo, gem, brew) where available, otherwise a GitHub release asset whose SHA-256 is verified against the release's checksum file (it refuses if none exists). Binaries go to `~/.w3pals-auditor/tools`. Exact commands are shown and confirmed once before anything runs. All installer recipes are documentation-based and untested. Any tool already on your `PATH` is found automatically.

Optional host audit: install Lynis from your distribution; used only by `scripts/Invoke-W3palsHostAudit.ps1`.
