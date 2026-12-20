#Requires -Version 7.2
<#
.SYNOPSIS
    W3pals Org Security Auditor: scans a GitHub organization with open-source scanners, locally and read-only.
.DESCRIPTION
    Workflow: organization -> repository scope -> audit profile -> technology detection -> scanner availability
    -> one confirmation -> per-repository execution -> JSON/CSV/HTML reports.
    Never modifies repositories, never pushes, never creates issues or pull requests, never uploads repository
    contents. Results stay under the output directory.
.EXAMPLE
    ./scripts/Invoke-W3palsAudit.ps1
.EXAMPLE
    ./scripts/Invoke-W3palsAudit.ps1 -Org my-org -Scope Active -Profile standard -NonInteractive -Yes
#>
[CmdletBinding()]
param(
    [string]$Org,
    [ValidateSet('All', 'Active', 'Archived', 'Custom')][string]$Scope,
    [string[]]$Repository,
    [string]$Profile,
    [string[]]$Scanner,
    [string]$PlanFile,
    [string]$OutputDir,
    [switch]$NonInteractive,
    [switch]$Yes,
    [switch]$NoAdvisoryNetwork,
    [switch]$SkipUpdate,
    [int]$Limit = 1000,
    [switch]$ListScanners
)
# Version 1.0 on purpose: reading an optional JSON setting that is absent must give $null, not an error.
Set-StrictMode -Version 1.0
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'src/Load.ps1')
Initialize-W3palsAuditor -Root $root
$exitCode = 0
$tempRoot = $null

try {
    Write-Host "`nW3pals Org Security Auditor" -ForegroundColor Cyan
    Write-Host 'Read-only, local, open-source scanners only.' -ForegroundColor DarkGray

    $settings = Get-W3palsSettings
    $registry = @(Get-ScannerRegistry)
    foreach ($r in Get-RefusedScanners) { Write-Warn "Scanner '$($r.Id)' refused by the licence gate: $($r.Reason)" }

    Write-Step 'Checking scanner availability'
    $availability = Get-ScannerAvailabilityMap -Scanners $registry
    foreach ($s in $registry) {
        $a = $availability[$s.id]
        $line = '{0,-18} {1,-15} {2}' -f $s.id, $s.category, $(if ($a.Available) { "available $($a.Version)" } else { "NOT AVAILABLE - $($a.Reason)" })
        if ($a.Available) { Write-Ok $line } else { Write-Warn $line }
    }
    if ($ListScanners) { return }
    Write-Info "Install missing tools with: ./scripts/Install-W3palsAuditor.ps1 -CheckOnly | -Category <name>"

    # ---- 1. organization -------------------------------------------------------------
    Write-Step 'Preflight: GitHub CLI'
    foreach ($t in 'git', 'gh') { if (-not (Get-Command $t -CommandType Application -ErrorAction SilentlyContinue)) { throw "'$t' is required but was not found on PATH." } }
    Test-GhAuth
    $plan = $null
    if ($PlanFile) { $plan = Get-Content -LiteralPath $PlanFile -Raw | ConvertFrom-Json; if (-not $Org) { $Org = $plan.organization }; if (-not $Scope -and $plan.scope) { $Scope = (Get-Culture).TextInfo.ToTitleCase($plan.scope) }; if (-not $Profile -and $plan.profile) { $Profile = $plan.profile } }
    if (-not $Org) {
        if ($NonInteractive) { throw 'Specify -Org (or a plan file) in non-interactive mode.' }
        $Org = Read-OwnerInteractive
    }
    if (-not (Test-SafeName -Name $Org -Kind Owner)) { throw "Invalid organization name '$Org'." }

    # ---- 2. repository scope -----------------------------------------------------------
    Write-Step "Listing repositories of $Org"
    $repos = @(Get-OwnerRepos -Owner $Org -Limit $Limit)
    if ($repos.Count -eq 0) { throw "No repositories found for '$Org' (or no access)." }
    Show-RepoTable -Repos $repos
    if (-not $Scope) {
        if ($NonInteractive) { $Scope = 'Active' }
        else {
            $c = Read-Menu -Title 'Repository scope' -Options @('Active repositories (archived excluded)', 'All repositories (archived included, read-only)', 'Archived repositories only', 'Custom selection') -Default 1
            $Scope = @('Active', 'All', 'Archived', 'Custom')[$c - 1]
        }
    }
    $selected = switch ($Scope) {
        'Active' { @($repos | Where-Object { -not $_.Archived }) }
        'All' { @($repos) }
        'Archived' { @($repos | Where-Object { $_.Archived }) }
        'Custom' {
            if ($Repository) { @($repos | Where-Object { $_.Name -in $Repository }) }
            elseif ($plan -and $plan.repositories) { @($repos | Where-Object { $plan.repositories.PSObject.Properties.Name -contains $_.Name }) }
            elseif ($NonInteractive) { throw '-Scope Custom needs -Repository in non-interactive mode.' }
            else { @(Select-Repos -Repos $repos -IncludeArchived) }
        }
    }
    $selected = @($selected)
    if ($selected.Count -eq 0) { throw 'No repositories selected.' }
    $archivedCount = @($selected | Where-Object Archived).Count
    Write-Info "$($selected.Count) repositories selected ($archivedCount archived: read-only, scanned from a local mirror only)."

    # ---- 3. audit profile ---------------------------------------------------------------
    $profiles = @(Get-AuditProfiles)
    if (-not $Profile) {
        if ($NonInteractive) { $Profile = 'standard' }
        else {
            $c = Read-Menu -Title 'Audit profile' -Options @($profiles | ForEach-Object { "$($_.label): $($_.description)" }) -Default 1
            $Profile = $profiles[$c - 1].id
        }
    }
    [void](Get-AuditProfile -Id $Profile)
    if ($Profile -eq 'custom' -and -not $Scanner) {
        if ($NonInteractive) { throw '-Profile custom needs -Scanner in non-interactive mode.' }
        $names = ($registry | ForEach-Object { $_.id }) -join ', '
        Write-Info "Scanners: $names"
        $Scanner = @((Read-Text -Prompt 'Comma-separated scanner IDs') -split '[,\s]+' | Where-Object { $_ })
    }
    $unknown = @($Scanner | Where-Object { $_ -and $_ -notin @($registry | ForEach-Object { $_.id }) })
    if ($unknown.Count -gt 0) { throw "Unknown or refused scanner id(s): $($unknown -join ', ')" }

    # ---- 4. technology detection ---------------------------------------------------------
    $outRoot = if ($OutputDir) { Expand-W3palsPath $OutputDir } else { Expand-W3palsPath $settings.paths.outputRoot }
    $orgRoot = Join-Path $outRoot $Org
    $mirrorRoot = Join-Path $orgRoot $settings.paths.mirrorsDirName
    New-Item -ItemType Directory -Force -Path $mirrorRoot | Out-Null
    Write-Step 'Detecting technologies (read-only mirrors)'
    $runs = [System.Collections.Generic.List[object]]::new()
    $i = 0
    foreach ($r in $selected) {
        $i++
        Write-Host ("[{0}/{1}] {2}" -f $i, $selected.Count, $r.Name) -ForegroundColor White
        $run = New-RepositoryRun -Org $Org -Repo $r -MirrorRoot $mirrorRoot -SkipUpdate:$SkipUpdate
        if ($run.Error) { Write-Fail $run.Error }
        elseif ($run.Empty) { Write-Warn 'empty repository' }
        else {
            $t = @($run.Tech.Detected | ForEach-Object { "$($_.Id)($($_.Confidence))" }) -join ', '
            Write-Info $(if ($t) { "technologies: $t" } else { 'technologies: none detected' })
        }
        $runs.Add($run)
    }

    # ---- 5. availability + selection ----------------------------------------------------------
    Write-Step 'Scanner plan (nothing is silently skipped)'
    $advisory = -not $NoAdvisoryNetwork -and [bool]$settings.privacy.allowAdvisoryNetwork
    $planByRepo = @{}
    foreach ($run in $runs) {
        if ($run.Empty -or $run.Error) { continue }
        $profileId = $Profile; $ids = @($Scanner)
        if ($plan -and $plan.repositories -and $plan.repositories.PSObject.Properties[$run.Repo.Name]) {
            $ov = $plan.repositories.($run.Repo.Name)
            if ($ov.PSObject.Properties['profile']) { $profileId = $ov.profile }
            if ($ov.PSObject.Properties['scanners']) { $ids = @($ov.scanners) }
        }
        $entries = @(Resolve-ScannerSelection -Registry $registry -Tech $run.Tech -Availability $availability -ProfileId $profileId -ExplicitIds $ids -AdvisoryNetwork $advisory -AllowBuildToolchain ([bool]$settings.execution.allowBuildToolchainScanners))
        $planByRepo[$run.Repo.Name] = $entries
        Show-ScannerPlan -Entries $entries -RepositoryName $run.Repo.Name
    }
    $orgScannerIds = @()
    if ($Profile -eq 'github-posture' -or $Scanner -contains 'legitify') {
        $orgScannerIds = @($registry | Where-Object { $_.runMode -eq 'org' -and ($Profile -eq 'github-posture' -or $_.id -in $Scanner) } | ForEach-Object { $_.id })
    }

    # ---- 6. confirmation -----------------------------------------------------------------------
    $allEntries = @($planByRepo.Values | ForEach-Object { $_ })
    $counts = $allEntries | Group-Object Status | ForEach-Object { "$($_.Count) $($_.Name)" }
    Write-Step 'Confirmation'
    Write-Info "Organization : $Org"
    Write-Info "Repositories : $($selected.Count) ($archivedCount archived)"
    Write-Info "Profile      : $Profile"
    Write-Info "Scanner runs : $($counts -join ', ')"
    if ($orgScannerIds.Count -gt 0) { Write-Info "Org-level    : $($orgScannerIds -join ', ')" }
    Write-Info "Advisory lookups (package names/versions only): $(if ($advisory) { 'enabled' } else { 'disabled' })"
    Write-Info "Output       : $orgRoot"
    Write-Info 'Repositories are never modified. Nothing is pushed or uploaded.'
    $notInstalled = @($allEntries | Where-Object Status -eq 'not_installed' | ForEach-Object { $_.Scanner.id } | Sort-Object -Unique)
    if ($notInstalled.Count -gt 0) { Write-Warn "Not installed (will be reported as not_installed, never as clean): $($notInstalled -join ', ')" }
    if (-not $Yes) {
        if ($NonInteractive) { throw 'Non-interactive mode requires -Yes to confirm.' }
        if (-not (Read-YesNo -Prompt 'Start the audit?' -Default $true)) { Write-Warn 'Cancelled. Nothing was scanned.'; return }
    }

    # ---- 7. execution --------------------------------------------------------------------------------
    $stamp = Get-Date -Format 'yyyy-MM-dd_HH-mm-ss'
    $runDir = Join-Path (Join-Path $orgRoot $settings.paths.reportsDirName) $stamp
    $tempRoot = Join-Path $orgRoot "tmp-$stamp"
    $wantToken = @($allEntries | Where-Object { $_.Scanner.tokenEnv }).Count -gt 0 -or $orgScannerIds.Count -gt 0
    $scan = New-ScanContext -TempRoot $tempRoot -AdvisoryNetwork $advisory -WantToken $wantToken
    New-Item -ItemType Directory -Force -Path (Join-Path $runDir 'repositories'), (Join-Path $runDir 'logs') | Out-Null
    $started = Get-Date
    $results = [System.Collections.Generic.List[object]]::new()
    $i = 0
    Write-Step 'Auditing'
    foreach ($run in $runs) {
        $i++
        Write-Host ("[{0}/{1}] {2}" -f $i, $runs.Count, $run.Repo.FullName) -ForegroundColor White
        $repoDir = Join-Path $runDir ("repositories/{0}_{1}" -f $Org, $run.Repo.Name)
        $entries = if ($planByRepo.ContainsKey($run.Repo.Name)) { $planByRepo[$run.Repo.Name] } else { @() }
        $rr = Invoke-RepositoryScan -Run $run -Entries $entries -Scan $scan -Availability $availability -RepoReportDir $repoDir
        Export-RepositorySummary -RepoResult $rr -Dir $repoDir
        $results.Add($rr)
    }
    $orgResults = @()
    if ($orgScannerIds.Count -gt 0) {
        Write-Host 'Organization-level scanners' -ForegroundColor White
        $orgResults = @(Invoke-OrganizationScanners -Registry $registry -Availability $availability -Ids $orgScannerIds -Org $Org -Scan $scan -ReportDir $runDir)
    }

    # ---- 8. reports -----------------------------------------------------------------------------------
    Write-Step 'Writing reports'
    $meta = [ordered]@{
        Organization = $Org; RunId = $scan.Id; GeneratedAt = (Get-Date).ToUniversalTime().ToString('o'); StartedAt = $started.ToUniversalTime().ToString('o')
        Profile = $Profile; Scope = $Scope; Repositories = $runs.Count; AdvisoryNetwork = $advisory
        Tools = @($registry | ForEach-Object { [ordered]@{ id = $_.id; available = $availability[$_.id].Available; version = $availability[$_.id].Version } })
        Notice = 'Local results. Not uploaded anywhere.'
    }
    Export-ConsolidatedReport -RunDir $runDir -Meta ([pscustomobject]$meta) -RepoResults $results.ToArray() -OrgResults $orgResults
    $tot = Get-SeverityCounts (@($results | ForEach-Object { $_.Findings }) + @($orgResults | ForEach-Object { $_.Findings }))
    Write-Ok "Reports: $runDir"
    Write-Info "Open consolidated/security-audit-report.html. Findings: $($tot.total) (critical $($tot.critical), high $($tot.high), medium $($tot.medium), low $($tot.low))."
    $incomplete = @($results | Where-Object { $_.Status -notin 'complete', 'empty' })
    if ($incomplete.Count -gt 0) { Write-Warn "$($incomplete.Count) repositories are incomplete (a scanner failed, timed out or is not installed)."; $exitCode = 2 }
}
catch { Write-Fail $_.Exception.Message; $exitCode = 1 }
finally { if ($tempRoot) { Remove-DirectorySafe -Path $tempRoot } }
exit $exitCode
