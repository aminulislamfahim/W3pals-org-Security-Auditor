#Requires -Version 7.2
<#
.SYNOPSIS
    Optional, separate host-level audit with Lynis. NOT part of the organization audit.
.DESCRIPTION
    Audits the machine this script runs on (read-only checks; Lynis does not change the system in "audit system" mode).
    Requires Linux, root, and an explicit typed authorization phrase from config/settings.json (hostAudit.authorizationPhrase).
    Integration status: documentation-based. The report.dat parser has never been run against real Lynis output.
.EXAMPLE
    sudo pwsh ./scripts/Invoke-W3palsHostAudit.ps1
#>
[CmdletBinding()]
param([string]$Authorization, [string]$OutputDir)
# Version 1.0 on purpose: reading an optional JSON setting that is absent must give $null, not an error.
Set-StrictMode -Version 1.0
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/Load.ps1')
Initialize-W3palsAuditor -Root $root
try {
    if (-not $IsLinux) { throw 'Host audit with Lynis is supported on Linux only.' }
    if ((id -u) -ne '0') { throw 'Run as root (sudo): Lynis needs it to read system configuration.' }
    $lynis = Get-Command lynis -CommandType Application -ErrorAction SilentlyContinue
    if (-not $lynis) { throw "Lynis is not installed. Install it from your distribution (package 'lynis'); see docs/INSTALLATION.md." }
    $phrase = (Get-W3palsSettings).hostAudit.authorizationPhrase
    Write-Warn 'This audits THIS HOST, not GitHub repositories. Only continue if you are authorized to audit this machine.'
    if (-not $Authorization) { $Authorization = Read-Text -Prompt "Type exactly: $phrase" }
    if ($Authorization -cne $phrase) { throw 'Authorization phrase did not match. Nothing was run.' }
    $stamp = Get-Date -Format 'yyyy-MM-dd_HH-mm-ss'
    $base = if ($OutputDir) { Expand-W3palsPath $OutputDir } else { Join-Path (Expand-W3palsPath (Get-W3palsSettings).paths.outputRoot) 'host-audit' }
    $dir = Join-Path $base $stamp
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $dat = Join-Path $dir 'lynis-report.dat'; $log = Join-Path $dir 'lynis.log'
    $r = Invoke-ScannerProcess -FilePath $lynis.Source -Arguments @('audit', 'system', '--quiet', '--no-colors', '--cronjob', '--report-file', $dat, '--logfile', $log) -TimeoutSeconds 1800
    if ($r.TimedOut) { throw 'Lynis timed out.' }
    if (-not (Test-Path $dat)) { throw "Lynis produced no report (exit $($r.ExitCode))." }
    $items = foreach ($line in Get-Content -LiteralPath $dat) {
        if ($line -match '^(warning|suggestion)\[\]=(.*)$') {
            $p = $Matches[2] -split '\|'
            [pscustomobject]@{ Kind = $Matches[1]; TestId = $p[0]; Description = $p[1]; Detail = $p[2]; Remediation = $p[3] }
        }
    }
    $items = @($items)
    $items | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $dir 'host-findings.json') -Encoding utf8
    Export-CsvReport -Path (Join-Path $dir 'host-findings.csv') -Records $items -Columns @('Kind','TestId','Description','Detail','Remediation')
    Write-Ok "Host audit written to $dir ($(@($items | Where-Object Kind -eq 'warning').Count) warnings, $(@($items | Where-Object Kind -eq 'suggestion').Count) suggestions)."
}
catch { Write-Fail $_.Exception.Message; exit 1 }
