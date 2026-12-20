#Requires -Version 7.2
<#
.SYNOPSIS
    Updates installed scanners. Only tools already installed are touched; asks for confirmation first.
.EXAMPLE
    ./scripts/Update-W3palsAuditor.ps1 -All
#>
[CmdletBinding()]
param([string[]]$Id, [string[]]$Category, [switch]$All, [switch]$Yes)
# Version 1.0 on purpose: reading an optional JSON setting that is absent must give $null, not an error.
Set-StrictMode -Version 1.0
$ErrorActionPreference = 'Stop'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'src/Load.ps1')
Initialize-W3palsAuditor -Root (Split-Path -Parent $PSScriptRoot)
try {
    if (-not $All -and -not $Id -and -not $Category) { $All = $true }
    Update-AuditTools -Id $Id -Category $Category -All:$All -Yes:$Yes
}
catch { Write-Fail $_.Exception.Message; exit 1 }
