#Requires -Version 7.2
<#
.SYNOPSIS
    Interactive security audit of GitHub repositories: pnpm, gitleaks, nodejs, nextjs.

.DESCRIPTION
    Asks which organization to scan, lists every repository with its metadata, lets you pick repositories
    and choose which audits run on which repository (same for all, per repository, or suggested by language).
    Mirrors only what is needed, extracts manifests without node_modules, and writes per-repository JSON plus
    combined CSV/JSON reports and an HTML overview.

    Run without parameters for the guided flow. Every prompt can be skipped with a parameter, so the same
    script works unattended (-NonInteractive).

.PARAMETER Org
    GitHub organization or user. Prompted when omitted.

.PARAMETER Repository
    Repository names to audit (wildcards allowed). Skips the repository prompt. Alias: -Repo.

.PARAMETER Audit
    Audits to run on every selected repository: pnpm, gitleaks, nodejs, nextjs. Skips the audit prompt.

.PARAMETER PlanFile
    JSON plan describing repositories and audits per repository (see config/audit-plan.example.json).

.PARAMETER OutputDir
    Where mirrors and reports go. Default: <Desktop>\org-audit

.PARAMETER IncludeArchived
    Include archived (read-only) repositories when selecting "all".

.PARAMETER ProdOnly
    pnpm audit --prod: ignore devDependencies.

.PARAMETER ShowSecrets
    Keep real secret values in gitleaks reports. Default is redacted.

.PARAMETER UseRepoNpmrc
    Copy each repository's .npmrc into the temp folder (needed for private registries; may contain registry settings).

.PARAMETER GitleaksConfig
    Path to a custom .gitleaks.toml.

.PARAMETER SkipUpdate
    Reuse existing mirrors without fetching new commits.

.PARAMETER NonInteractive
    Never prompt. Requires -Org. Selects all non-archived repositories unless -Repository or -PlanFile is given,
    and uses suggested audits unless -Audit is given.

.PARAMETER SavePlan
    Write the chosen plan to <OutputDir>\<Org>\audit-plan.json for reuse with -PlanFile.

.EXAMPLE
    ./Invoke-OrgAudit.ps1
    Guided flow.

.EXAMPLE
    ./Invoke-OrgAudit.ps1 -Org ZMC-Technologies-Limited -Repository web-*, api -Audit pnpm, gitleaks
    Two repository patterns, two audits, no prompts for those.

.EXAMPLE
    ./Invoke-OrgAudit.ps1 -PlanFile ./config/audit-plan.example.json -NonInteractive
    Fully scripted run from a saved plan.
#>
[CmdletBinding()]
param(
    [string]$Org,
    [Alias('Repo')][string[]]$Repository,
    [ValidateSet('pnpm', 'gitleaks', 'nodejs', 'nextjs')][string[]]$Audit,
    [string]$PlanFile,
    [string]$OutputDir,
    [switch]$IncludeArchived,
    [switch]$ProdOnly,
    [switch]$ShowSecrets,
    [switch]$UseRepoNpmrc,
    [string]$GitleaksConfig,
    [switch]$SkipUpdate,
    [switch]$NonInteractive,
    [switch]$SavePlan,
    [ValidateRange(1, 5000)][int]$Limit = 1000,
    [ValidateRange(10, 5000)][int]$MaxManifests = 300
)

$ErrorActionPreference = 'Stop'
$ToolkitVersion = '1.0.0'
$exitCode = 0

foreach ($module in 'Common', 'GitHub', 'Plan', 'Extract', 'Audit.Pnpm', 'Audit.Gitleaks', 'Audit.NodeJs', 'Audit.NextJs', 'Report', 'Runner') {
    . (Join-Path $PSScriptRoot "src/$module.ps1")
}

try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [Console]::OutputEncoding } catch { }

$startedAt = Get-Date
$runId = $startedAt.ToString('yyyyMMdd-HHmmss')
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) "org-audit-$([guid]::NewGuid().ToString('N'))"

try {
    Write-Host ""
    Write-Host "Org Audit Toolkit $ToolkitVersion  -  pnpm | gitleaks | nodejs | nextjs" -ForegroundColor Cyan

    # ---- 1. Preflight ---------------------------------------------------------
    Write-Step 'Preflight: tools and GitHub login'
    $tools = Get-ToolStatus
    Show-ToolStatus -Tools $tools
    foreach ($required in 'gh', 'git') {
        if (-not $tools[$required].Found) { throw "'$required' is required but was not found on PATH." }
    }
    Test-GhAuth
    Write-Ok 'GitHub CLI is authenticated.'
    $unavailable = Get-AvailableAudits -Tools $tools
    foreach ($k in $unavailable.Keys) { if ($unavailable[$k]) { Write-Warn "Audit '$k' is unavailable: $($unavailable[$k])." } }
    if ($GitleaksConfig -and -not (Test-Path -LiteralPath $GitleaksConfig)) { throw "Gitleaks config not found: $GitleaksConfig" }

    # ---- 2. Which organization? -----------------------------------------------
    $planDoc = $null
    if ($PlanFile) {
        $planDoc = Read-PlanFile -Path $PlanFile
        if (-not $Org -and $planDoc.Org) { $Org = $planDoc.Org }
        if ($planDoc.IncludeArchived) { $IncludeArchived = $true }
    }
    if (-not $Org) {
        if ($NonInteractive) { throw '-Org is required with -NonInteractive (or set "org" in the plan file).' }
        $Org = Read-OwnerInteractive
    }
    if (-not (Test-SafeName -Name $Org -Kind Owner)) { throw "Invalid organization or user name: '$Org'" }

    # ---- 3. Repository information --------------------------------------------
    Write-Step "Repositories in '$Org'"
    $allRepos = @(Get-OwnerRepos -Owner $Org -Limit $Limit)
    if ($allRepos.Count -eq 0) { throw "No repositories visible for '$Org'. Check the name and your access." }
    Show-RepoTable -Repos $allRepos

    # ---- 4. Which repositories? -----------------------------------------------
    $plan = $null
    if ($planDoc) {
        $selected = [System.Collections.Generic.List[object]]::new()
        $plan = [ordered]@{}
        foreach ($name in $planDoc.Repos.Keys) {
            $hit = $allRepos | Where-Object { $_.Name -ieq $name } | Select-Object -First 1
            if (-not $hit) { Write-Warn "Plan lists '$name' but it was not found in $Org."; continue }
            $selected.Add($hit)
            $plan[$hit.Name] = @(Remove-UnavailableAudits -Audits $planDoc.Repos[$name] -Unavailable $unavailable)
        }
        if ($planDoc.ScanUnlisted) {
            foreach ($r in $allRepos) {
                if ($plan.Contains($r.Name)) { continue }
                if ($r.Archived -and -not $IncludeArchived) { continue }
                $selected.Add($r)
                $a = if ($planDoc.Defaults.Count) { $planDoc.Defaults } else { Get-SuggestedAudits $r }
                $plan[$r.Name] = @(Remove-UnavailableAudits -Audits $a -Unavailable $unavailable)
            }
        }
        $selected = @($selected)
    }
    elseif ($Repository) {
        $selected = @($allRepos | Where-Object { $n = $_.Name; @($Repository | Where-Object { $n -like $_ }).Count -gt 0 })
    }
    elseif ($NonInteractive) {
        $selected = @($allRepos | Where-Object { $IncludeArchived -or -not $_.Archived })
    }
    else {
        $selected = @(Select-Repos -Repos $allRepos -IncludeArchived:$IncludeArchived)
    }
    if ($selected.Count -eq 0) { throw 'No repositories selected.' }

    # ---- 5. Which audits on which repository? ---------------------------------
    if (-not $plan) {
        $plan = New-AuditPlan -Repos $selected -Audit $Audit -Unavailable $unavailable -NonInteractive:$NonInteractive
    }
    $selected = @($selected | Where-Object { $plan[$_.Name].Count -gt 0 })
    if ($selected.Count -eq 0) { throw 'Nothing to run: no repository has an available audit.' }

    Write-Step 'Audit plan'
    Show-AuditPlan -Repos $selected -Plan $plan

    $baseDir = $OutputDir
    if (-not $baseDir) {
        $desktop = [Environment]::GetFolderPath('Desktop')
        if (-not $desktop) { $desktop = $HOME }
        $baseDir = Join-Path $desktop 'org-audit'
    }
    $orgRoot = Join-Path $baseDir $Org
    if ($SavePlan -or (-not $NonInteractive -and -not $planDoc -and (Read-YesNo -Prompt 'Save this plan for reuse with -PlanFile?' -Default $false))) {
        $planPath = Join-Path $orgRoot 'audit-plan.json'
        $filtered = [ordered]@{}
        foreach ($r in $selected) { $filtered[$r.Name] = $plan[$r.Name] }
        Save-PlanFile -Path $planPath -Owner $Org -Plan $filtered -IncludeArchived ([bool]$IncludeArchived)
        Write-Ok "Plan saved: $planPath"
    }
    if (-not $NonInteractive) {
        if (-not (Read-YesNo -Prompt "Start auditing $($selected.Count) repositories?" -Default $true)) { Write-Host 'Cancelled.'; return }
    }

    # ---- 6. Run ---------------------------------------------------------------
    $mirrorRoot = Join-Path $orgRoot 'mirrors'
    $runDir = Join-Path $orgRoot "runs/$runId"
    $reposDir = Join-Path $runDir 'repos'
    New-Item -ItemType Directory -Force -Path $mirrorRoot, $reposDir, $tempRoot | Out-Null

    $options = [pscustomobject]@{
        ProdOnly       = [bool]$ProdOnly
        ShowSecrets    = [bool]$ShowSecrets
        UseRepoNpmrc   = [bool]$UseRepoNpmrc
        GitleaksConfig = $GitleaksConfig
        SkipUpdate     = [bool]$SkipUpdate
        MaxManifests   = $MaxManifests
        PnpmAvailable  = [bool]$tools['pnpm'].Found
    }

    $results = [System.Collections.Generic.List[object]]::new()
    $i = 0
    foreach ($item in $selected) {
        $i++
        Write-Step "[$i/$($selected.Count)] $($item.FullName)  ->  $($plan[$item.Name] -join ', ')"
        $results.Add((Invoke-RepoAudit -Repo $item -Audits $plan[$item.Name] -MirrorRoot $mirrorRoot -TempRoot $tempRoot `
                    -RepoReportDir (Join-Path $reposDir $item.Name) -Options $options))
    }

    # ---- 7. Reports -----------------------------------------------------------
    Write-Step 'Writing combined reports'
    $planSummary = [ordered]@{}
    foreach ($r in $selected) { $planSummary[$r.Name] = @($plan[$r.Name]) }
    $toolVersions = [ordered]@{}
    foreach ($t in $tools.Values) { $toolVersions[$t.Name] = if ($t.Found) { $t.Version } else { 'not installed' } }
    $manifest = [ordered]@{
        schemaVersion  = '1.0'
        toolkitVersion = $ToolkitVersion
        organization   = $Org
        runId          = $runId
        startedAt      = $startedAt.ToUniversalTime().ToString('o')
        finishedAt     = (Get-Date).ToUniversalTime().ToString('o')
        options        = [ordered]@{
            prodOnly        = [bool]$ProdOnly
            showSecrets     = [bool]$ShowSecrets
            useRepoNpmrc    = [bool]$UseRepoNpmrc
            skipUpdate      = [bool]$SkipUpdate
            includeArchived = [bool]$IncludeArchived
            customGitleaksConfig = [bool]$GitleaksConfig
        }
        nodeEolSource  = if ($script:NodeReleaseInfo) { $script:NodeReleaseInfo.Source } else { $null }
        tools          = $toolVersions
        plan           = $planSummary
    }
    $combined = Export-CombinedReports -RunDir $runDir -Results @($results) -Manifest $manifest

    # ---- 8. Console summary ---------------------------------------------------
    $sevCounts = @{}
    foreach ($g in @($combined.Pnpm | Group-Object Severity)) { $sevCounts[$g.Name] = $g.Count }
    $sevText = (@('critical', 'high', 'moderate', 'low') | ForEach-Object { "$_=$([int]$sevCounts[$_])" }) -join '  '
    $failed = @($results | Where-Object { $_.Status.Values -contains 'error' }).Count

    Write-Host "`n================ AUDIT COMPLETE ================" -ForegroundColor Cyan
    Write-Host ("Repositories audited   : {0}  ({1} with errors)" -f $results.Count, $failed)
    Write-Host ("pnpm advisories        : {0}   [{1}]" -f $combined.Pnpm.Count, $sevText) -ForegroundColor Yellow
    Write-Host ("Gitleaks findings      : {0}" -f $combined.Secrets.Count) -ForegroundColor Yellow
    Write-Host ("Node.js/Next.js findings: {0}" -f $combined.Findings.Count) -ForegroundColor Yellow
    Write-Host "Reports                : $runDir"
    Write-Host "  report.html, org-audit-summary.csv/json, combined-pnpm-audit.csv/json,"
    Write-Host "  combined-gitleaks-report.csv/json, combined-config-findings.csv/json, repos/<repo>/*.json"
    if (-not $ShowSecrets -and $combined.Secrets.Count -gt 0) { Write-Host 'Secrets in reports are redacted. Use -ShowSecrets only on a trusted machine.' }
}
catch {
    Write-Host ""
    Write-Fail $_.Exception.Message
    if ($_.ScriptStackTrace -and $VerbosePreference -ne 'SilentlyContinue') { Write-Host $_.ScriptStackTrace }
    $exitCode = 1
}
finally {
    if (Test-Path -LiteralPath $tempRoot) { Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue }
}

exit $exitCode
