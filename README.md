# W3pals Org Security Auditor

Scans **every repository in your GitHub organization** for security problems and gives you a report you can open in a browser.

It looks for four kinds of problems:

| What it checks | Plain meaning |
|---|---|
| Dependencies | Libraries your code uses that have known security holes |
| Secrets | Passwords, tokens and keys that were committed by mistake |
| Source code | Risky code patterns |
| Infrastructure files | Unsafe Docker, Kubernetes and Terraform settings |

It only **reads** your repositories. It never changes code, never pushes, never opens issues or pull requests, and never sends your code to any online service. Results stay on your computer.

> **Honest status.** The code was written without being able to run PowerShell, so it has never been run by its author. Expect to hit a small bug on your first run, and please report it. Run the self-test (Step 6) before your first real scan. Details: [docs/TOOL-INVENTORY.md](docs/TOOL-INVENTORY.md).

---

## Contents
1. [Before you install](#part-1--before-you-install)
2. [Installation](#part-2--installation)
3. [User guide: running a scan](#part-3--user-guide)
4. [Reading the report](#part-4--reading-the-report)
5. [Common problems](#part-5--common-problems)
6. [Safety promises](#part-6--safety-promises)

---

# Part 1 — Before you install

## What you need

| You need | Why | How to check |
|---|---|---|
| A computer with Windows 10/11, macOS or Linux | Runs the tool | |
| **PowerShell 7.2 or newer** | The tool is written in it | `pwsh --version` |
| **Git** | Downloads copies of your repositories | `git --version` |
| **GitHub CLI (`gh`)** | Logs in to GitHub and lists repositories | `gh --version` |
| A GitHub account that can **read** the organization's repositories | Read-only access is enough | |
| About 1 GB of free disk space (more for big organizations) | Local copies and reports | |
| Internet | To talk to GitHub and install scanners | |

Do not use "Windows PowerShell" (the blue one, version 5). You need **PowerShell 7** (command `pwsh`).

## Install the prerequisites (skip what you already have)

**Windows** — open *Terminal* or *Command Prompt* and run:
```
winget install Microsoft.PowerShell
winget install Git.Git
winget install GitHub.cli
```
Close the window and open a new one afterwards.

**macOS** (needs [Homebrew](https://brew.sh)):
```
brew install powershell git gh
```

**Linux** — install Git with your package manager (`sudo apt install git`), then follow the official guides for [PowerShell](https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-linux) and [GitHub CLI](https://github.com/cli/cli/blob/trunk/docs/install_linux.md).

## Log in to GitHub (one time)

```
gh auth login
```
Choose **GitHub.com**, then **HTTPS**, then **Login with a web browser**, and follow the steps. If your organization requires it, approve the login for the organization on GitHub.

To make sure it worked:
```
gh auth status
```

> Tip: a read-only account or token is best. This tool never needs write access.

---

# Part 2 — Installation

## Step 1. Get the project
Either of these works:
- **From a ZIP file:** right-click `W3pals-org-Security-Auditor.zip` → **Extract All** → extract into `Documents`.
- **From GitHub:** on your repository page click **Code → Download ZIP**, then Extract All. The folder is then called `W3pals-org-Security-Auditor-main` (with `-main`). That is fine.

Windows often creates a folder **inside** a folder. The right one is the folder that **directly contains** `README.md`, `scripts`, `src` and `config`.

## Step 2. Open PowerShell 7 inside that folder
Open the folder in File Explorer, click the address bar, type `pwsh`, press Enter. A PowerShell 7 window opens already inside the folder.

Or open PowerShell 7 yourself and type (use your own folder name):
```powershell
cd "$HOME\Documents\W3pals-org-Security-Auditor-main"
```
**Check you are in the right place.** Run `dir`. You must see `README.md`, `scripts`, `src`, `config`. If you do not, you are one folder too high or too low: use `cd` to move. Every command below only works from this folder.

## Step 3. (Windows only) allow scripts for this window
```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```
This only lasts until you close the window.

## Step 4. See which scanners you already have
```powershell
./scripts/Install-W3palsAuditor.ps1 -CheckOnly
```
You get a table with one row per scanner. `Installed = False` just means that scanner is missing. That is normal on a fresh computer. Missing scanners are shown as **not_installed** in the report, never as "clean".

If this step prints a red error instead of a table, copy the whole message (including the file name and line number) and report it. Do not try to edit the scripts yourself.

## Step 5. Install the scanners you want
Start small. Secrets and dependencies give the most value:
```powershell
./scripts/Install-W3palsAuditor.ps1 -Category Secrets
./scripts/Install-W3palsAuditor.ps1 -Category Dependencies
```
The installer first shows you the exact commands, then asks once: type `y` to continue. Nothing is installed without your yes.

Other options:
```powershell
./scripts/Install-W3palsAuditor.ps1 -Category SAST            # source-code checks
./scripts/Install-W3palsAuditor.ps1 -Category Infrastructure  # Docker / Kubernetes / Terraform
./scripts/Install-W3palsAuditor.ps1 -Id gitleaks,trivy        # specific tools
./scripts/Install-W3palsAuditor.ps1 -All                      # everything
```
Some tools install through Python (`pip`), Node (`npm`) or Go. If a tool needs one of these and you do not have it, the installer tells you.

**After installing, check again** with `./scripts/Install-W3palsAuditor.ps1 -CheckOnly`. The tool should now show `Installed = True`. If it still shows False, close PowerShell, open a new window, go back to the folder and check again: Windows only sees newly installed programs in a new window.

## Step 6. Run the self-test
```powershell
./scripts/Test-W3palsAuditor.ps1
```
It checks the configuration and licence rules without touching GitHub. Every line should say OK. If a line fails, see [Common problems](#part-5--common-problems).

To keep tools up to date later: `./scripts/Update-W3palsAuditor.ps1`

**Installation is done.**

---

# Part 3 — User guide

## Run your first scan
```powershell
./scripts/Invoke-W3palsAudit.ps1
```
The tool asks you simple questions. Press Enter to accept the suggestion in brackets.

| # | It asks | What to answer |
|---|---|---|
| 1 | **Which organization?** | Pick from the list or type the exact GitHub name, for example `my-company` |
| 2 | **Which repositories?** | *Active* (recommended), *All*, *Archived only*, or *Custom* to pick by number |
| 3 | **Which audit profile?** | *Standard* is a good start (see table below) |
| 4 | It detects each repository's languages | Nothing to do; wait |
| 5 | It shows which scanners will run, skip or are missing | Read it. Missing tools are listed |
| 6 | **Start the audit?** | `y` to start, `n` to cancel (nothing is scanned) |

A progress line is shown for every repository. Large organizations take a while.

### Audit profiles
| Profile | Use it when |
|---|---|
| **standard** | Your first scan: dependencies, secrets and source code |
| **full** | You want everything, including Docker/Kubernetes/Terraform |
| dependency | Only vulnerable libraries |
| secret | Only leaked passwords and tokens |
| source-code | Only risky code patterns |
| infrastructure | Only infrastructure files |
| github-posture | Organization settings and repository hygiene |
| custom | You type the exact scanners you want |

### What does "archived" mean?
An **archived** repository is one its owner marked read-only on GitHub: nobody can push to it or open issues. It is still readable, so it can still contain leaked secrets or old vulnerable libraries. Choose *Active* to skip archived repositories, or *All* / *Archived only* to include them. They are only read, never changed.

### Different audits for different repositories
Copy `config/audit-plan.example.json`, edit it, then run:
```powershell
./scripts/Invoke-W3palsAudit.ps1 -PlanFile ./my-plan.json
```
```json
{
  "organization": "my-company",
  "scope": "active",
  "profile": "standard",
  "repositories": {
    "api-service":    { "profile": "full" },
    "marketing-site": { "scanners": ["gitleaks", "osv-scanner"] }
  }
}
```
Repositories not listed use the default profile. A scanner only runs on a repository where its language is detected.

### Skip the questions (for advanced use)
```powershell
./scripts/Invoke-W3palsAudit.ps1 -Org my-company -Scope Active -Profile standard -NonInteractive -Yes
./scripts/Invoke-W3palsAudit.ps1 -Org my-company -Scope Custom -Repository api,web -Profile secret -NonInteractive -Yes
./scripts/Invoke-W3palsAudit.ps1 -ListScanners
```
Useful switches: `-NoAdvisoryNetwork` (do not look up vulnerability databases online), `-SkipUpdate` (reuse earlier downloads), `-OutputDir <folder>`.

## Optional: audit this computer
`./scripts/Invoke-W3palsHostAudit.ps1` checks the machine itself with Lynis (Linux only, needs `sudo`). You must type the phrase `I AUTHORIZE HOST AUDIT`. It is separate from the GitHub scan; only use it on machines you are allowed to audit.

---

# Part 4 — Reading the report

Reports are saved in your home folder:
```
~/w3pals-audit/<organization>/reports/<date_time>/
```
At the end the tool prints the exact path.

**Start here:** open `consolidated/security-audit-report.html` in any browser.

| File | Contains |
|---|---|
| `consolidated/security-audit-report.html` | Readable overview |
| `consolidated/all-findings.csv` | Every finding; open in Excel or Google Sheets |
| `consolidated/all-findings.json` | Same, for programs |
| `consolidated/module-status.csv` | What ran for each repository and how it ended |
| `consolidated/repository-status.csv` | One line per repository |
| `repositories/<org>_<repo>/` | Per-repository results, one folder per scanner |

### Severity
Critical → High → Medium → Low → Info. **Unknown** means the scanner gives no severity; it does not mean safe.

### Scanner status (very important)
| Status | Meaning |
|---|---|
| success | Ran, found nothing |
| success_with_findings | Ran, found something |
| not_applicable | The repository has nothing this scanner checks |
| **not_installed** | **Scanner missing: this part was NOT checked** |
| skipped | Turned off by a setting |
| **failed** | **It crashed: this part was NOT checked** |
| **timed_out** | **It took too long: NOT checked** |

A repository is marked **incomplete** if anything is not_installed, failed or timed_out. Incomplete never means clean.

Secret values are always hidden as `[REDACTED]`. If you find a leaked secret, rotate it on the provider's site; deleting the file from git is not enough.

---

# Part 5 — Common problems and known limits

| Problem | Fix |
|---|---|
| `pwsh` is not recognized | PowerShell 7 is not installed or you need a new terminal window (Part 1) |
| "running scripts is disabled" | Run the command in Step 3 |
| `gh` is not recognized | Install GitHub CLI (Part 1), open a new window |
| "not logged in" | `gh auth login` |
| Organization missing from the list, or "no repositories" | Type its exact name. If it still fails: `gh auth refresh -s read:org`, and make sure your account has access |
| A scanner says **not_installed** | Run the installer for it (Step 5) |
| A scanner says **failed** | See the log in `logs/` inside the report folder. Its output format may not match what the tool expects; please report it |
| **timed_out** | Raise that scanner's `timeoutSeconds` in `config/scanner-registry.json` |
| "The variable ... cannot be retrieved because it has not been set", or "property ... cannot be found" | You have an older copy of the project. Get the latest ZIP, or see `docs/PATCH-2026-12-20.md` for the exact files to replace |
| A tool installed with `pip` still shows `Installed = False` | Windows keeps pip programs in a folder that is not on PATH. The latest version looks there automatically; also try a new PowerShell window |
| A script stops with another PowerShell error | The code has never been run by its author; please send the whole error text |

**Known limits (be aware before relying on results):**
- Several scanner integrations follow documentation only and were never run; see `docs/TOOL-INVENTORY.md`. If one shows `failed`, that part was not checked.
- Legitify has no parser yet and always reports `failed`.
- Windows `.cmd` programs (for example `npm`) may fail on unusual arguments.
- The code is young: treat your first scans as a trial, and compare a few results with the tools' own output.

More detail: [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md).

---

# Part 6 — Safety promises

- Read-only: no code changes, pushes, issues, pull requests, branches or setting changes.
- Your GitHub token is not handed to scanners, except the two GitHub-posture tools that need it.
- Secrets are redacted in every report and log.
- Your code is never uploaded to an online scanning service. No telemetry.
- Only open-source tools that run locally are used. See [docs/LICENSING-POLICY.md](docs/LICENSING-POLICY.md).

---

## More documentation
[Installation details](docs/INSTALLATION.md) · [User guide](docs/USER-GUIDE.md) · [Architecture and diagrams](docs/ARCHITECTURE.md) · [Tool inventory](docs/TOOL-INVENTORY.md) · [Scanner matrix](docs/SCANNER-MATRIX.md) · [Audit modules](docs/AUDIT-MODULES.md) · [Security](docs/SECURITY.md) · [Changelog](docs/CHANGELOG.md)

The older entry point `Invoke-OrgAudit.ps1` (pnpm, Gitleaks, Node.js, Next.js only) is still included.

*Built by W3Pals.*
