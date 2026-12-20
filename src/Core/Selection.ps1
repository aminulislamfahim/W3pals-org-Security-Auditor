# Scanner selection: profile -> candidate scanners -> status per scanner. Nothing is ever dropped silently.

function Resolve-ScannerSelection {
    param(
        [Parameter(Mandatory)]$Registry,
        [Parameter(Mandatory)]$Tech,
        [Parameter(Mandatory)][hashtable]$Availability,
        [Parameter(Mandatory)][string]$ProfileId,
        [string[]]$ExplicitIds = @(),
        [bool]$AdvisoryNetwork = $true,
        [bool]$AllowBuildToolchain = $false
    )
    $profile = Get-AuditProfile -Id $ProfileId
    $entries = [System.Collections.Generic.List[object]]::new()
    foreach ($s in $Registry) {
        $selected = $false
        if ($ExplicitIds.Count -gt 0) { $selected = $s.id -in $ExplicitIds }
        elseif (-not $profile.custom) { $selected = ($s.category -in @($profile.categories)) -or ($s.id -in @($profile.include)) }
        if (-not $selected) { continue }
        if ($s.runMode -eq 'org') { continue }   # organization-level scanners are run once per organization

        $status = 'planned'; $reason = ''
        $techs = @($s.technologies)
        $applicable = ($techs -contains 'any') -or ($techs -contains 'github') -or (@($techs | Where-Object { $_ -in $Tech.Ids }).Count -gt 0)
        $av = $Availability[$s.id]
        if (-not $applicable) { $status = 'not_applicable'; $reason = 'no matching technology detected in this repository' }
        elseif (-not $av -or -not $av.Available) { $status = 'not_installed'; $reason = if ($av) { $av.Reason } else { 'availability not checked' } }
        elseif ($s.network -eq 'advisory-lookup' -and -not $AdvisoryNetwork) { $status = 'skipped'; $reason = 'advisory lookups disabled (privacy.allowAdvisoryNetwork = false)' }
        elseif ($s.requiresBuildToolchain -and -not $AllowBuildToolchain) { $status = 'skipped'; $reason = 'needs a build toolchain that could run repository-controlled code; enable execution.allowBuildToolchainScanners to allow' }
        $entries.Add([pscustomobject]@{ Scanner = $s; Status = $status; Reason = $reason })
    }
    $entries.ToArray()
}

function Show-ScannerPlan {
    param($Entries, [string]$RepositoryName)
    Write-Host "  $RepositoryName" -ForegroundColor White
    foreach ($e in $Entries) {
        $color = switch ($e.Status) { 'planned' { 'Green' } 'not_applicable' { 'DarkGray' } default { 'Yellow' } }
        $note = if ($e.Reason) { " - $($e.Reason)" } else { '' }
        Write-Host ("    {0,-18} {1,-15}{2}" -f $e.Scanner.id, $e.Status, $note) -ForegroundColor $color
    }
}
