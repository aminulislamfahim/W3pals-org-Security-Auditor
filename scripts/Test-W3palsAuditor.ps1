#Requires -Version 7.2
<#
.SYNOPSIS
    Self-test: configuration validity, licence gate, registry cross-checks, and (if installed) the Pester suite.
    No GitHub access, no credentials and no network are needed.
#>
[CmdletBinding()]
param([switch]$SkipPester)
# Version 1.0 on purpose: reading an optional JSON setting that is absent must give $null, not an error.
Set-StrictMode -Version 1.0
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/Load.ps1')
Initialize-W3palsAuditor -Root $root
$fail = 0
function Check([string]$Name, [scriptblock]$Test) {
    try { $r = & $Test; if ($r -eq $false) { throw 'returned false' }; Write-Ok $Name }
    catch { Write-Fail "$Name : $($_.Exception.Message)"; $script:fail++ }
}
foreach ($n in 'scanner-registry', 'technology-mapping', 'audit-profiles', 'excluded-tools', 'tool-licenses', 'settings') {
    Check "config/$n.json parses" { [void](Read-W3palsConfig $n) }
}
Check 'licence gate refused nothing unexpectedly' { @(Get-RefusedScanners).Count -eq 0 }
$reg = @(Get-ScannerRegistry)
Check "registry has scanners ($($reg.Count))" { $reg.Count -gt 0 }
Check 'every scanner has a parser' { $missing = @($reg | Where-Object { $_.runMode -ne 'builtin' -and -not $script:ParserMap.ContainsKey($_.parser) }); if ($missing) { throw ($missing.id -join ', ') } }
Check 'every technology has a detector wrapper' { foreach ($f in 'JavaScript', 'TypeScript', 'Python', 'Go', 'Rust', 'PHP', 'Ruby', 'Java', 'Containers', 'IaC') { if (-not (Test-Path (Join-Path $root "src/Detection/Detect-$f.ps1"))) { throw $f } } }
Check 'licence records pass' { $bad = @(Test-AuditToolLicenses | Where-Object Result -eq 'fail'); if ($bad) { throw ($bad | ForEach-Object { "$($_.ToolId): $($_.Message)" }) -join '; ' } }
Check 'no excluded tool is in the registry' { $ex = @((Read-W3palsConfig 'excluded-tools').excluded | ForEach-Object { $_.id }); $bad = @($reg | Where-Object { $_.id -in $ex }); if ($bad) { throw ($bad.id -join ', ') } }
if (-not $SkipPester) {
    $p = Get-Module -ListAvailable Pester | Where-Object Version -ge ([version]'5.0') | Select-Object -First 1
    if ($p) {
        Import-Module Pester -MinimumVersion 5.0
        $res = Invoke-Pester -Path (Join-Path $root 'tests') -PassThru -Output Minimal
        if ($res.FailedCount -gt 0) { $fail += $res.FailedCount }
    } else { Write-Warn 'Pester 5 not installed: unit and integration tests skipped. Install-Module Pester -Scope CurrentUser' }
}
if ($fail -gt 0) { Write-Fail "$fail check(s) failed."; exit 1 }
Write-Ok 'All checks passed.'
