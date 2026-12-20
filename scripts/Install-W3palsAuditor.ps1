#Requires -Version 7.2
<#
.SYNOPSIS
    Discovers, installs and verifies the open-source tools used by the W3pals auditor. Independent of the audit engine.
.EXAMPLE
    ./scripts/Install-W3palsAuditor.ps1 -CheckOnly
.EXAMPLE
    ./scripts/Install-W3palsAuditor.ps1 -Category Secrets
.EXAMPLE
    ./scripts/Install-W3palsAuditor.ps1 -Id gitleaks,trivy
.NOTES
    Nothing is installed without showing the exact commands and asking once for confirmation (use -Yes to pre-confirm).
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$CheckOnly,
    [string[]]$Category,
    [string[]]$Id,
    [switch]$All,
    [switch]$Upgrade,
    [switch]$Yes
)
# Version 1.0 on purpose: reading an optional JSON setting that is absent must give $null, not an error.
Set-StrictMode -Version 1.0
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'src/Load.ps1')
Initialize-W3palsAuditor -Root (Split-Path -Parent $PSScriptRoot)
try {
    $catalog = @(Get-AuditToolCatalog)
    Show-AuditToolCatalog -Catalog $catalog
    if ($CheckOnly -or (-not $All -and -not $Category -and -not $Id)) {
        Write-Info 'Check only. To install: -Category Dependencies|Secrets|SAST|Infrastructure|GitHub, -Id <tool>, or -All.'
        return
    }
    Install-AuditTools -Id $Id -Category $Category -All:$All -Upgrade:$Upgrade -Yes:$Yes
}
catch { Write-Fail $_.Exception.Message; exit 1 }
