# Plan.ps1 - the audit catalog and the "which audits on which repo" plan.
# Requires Common.ps1.

$script:AuditCatalog = [ordered]@{
    pnpm     = [pscustomobject]@{ Name = 'pnpm'; Label = 'pnpm audit'; Tool = 'pnpm'; Description = 'Known vulnerabilities (CVE/GHSA) with exact dependency paths' }
    gitleaks = [pscustomobject]@{ Name = 'gitleaks'; Label = 'Gitleaks'; Tool = 'gitleaks'; Description = 'Secrets anywhere in the full git history (all branches and tags)' }
    nodejs   = [pscustomobject]@{ Name = 'nodejs'; Label = 'Node.js hygiene'; Tool = $null; Description = 'EOL runtimes, engines pins, lockfiles, risky dependency sources, install scripts, committed .env' }
    nextjs   = [pscustomobject]@{ Name = 'nextjs'; Label = 'Next.js'; Tool = $null; Description = 'Next.js version and advisories, next.config hardening, middleware review' }
}

$script:JsLikeLanguages = @('JavaScript', 'TypeScript', 'Vue', 'Svelte', 'HTML', 'CSS', 'SCSS', 'MDX', 'Astro', 'CoffeeScript')

function Get-AuditNames { @($script:AuditCatalog.Keys) }

function Get-SuggestedAudits {
    <# Gitleaks everywhere; Node-related audits for JS/TS-like repos. #>
    param($Repo)
    if ($Repo.Language -in $script:JsLikeLanguages) { return @('pnpm', 'gitleaks', 'nodejs', 'nextjs') }
    @('gitleaks')
}

function Get-AvailableAudits {
    <# Which audits can run given the tools installed. Returns name -> reason (empty string = available). #>
    param($Tools)
    $result = [ordered]@{}
    foreach ($a in $script:AuditCatalog.Values) {
        if ($a.Tool -and -not $Tools[$a.Tool].Found) { $result[$a.Name] = "$($a.Tool) is not installed" }
        else { $result[$a.Name] = '' }
    }
    $result
}

function Read-AuditChoice {
    <# Prompts for a set of audits. Accepts 1,3 / names / a (all) / Enter (default). #>
    param([string[]]$Default, $Unavailable)
    $names = Get-AuditNames
    Write-Host ""
    for ($i = 0; $i -lt $names.Count; $i++) {
        $a = $script:AuditCatalog[$names[$i]]
        $note = if ($Unavailable[$a.Name]) { "  (unavailable: $($Unavailable[$a.Name]))" } else { '' }
        Write-Host ("  [{0}] {1,-10} {2}{3}" -f ($i + 1), $a.Name, $a.Description, $note)
    }
    $defText = if ($Default.Count) { $Default -join ',' } else { 'none' }
    while ($true) {
        $v = Read-Host "Audits: numbers or names, 'a' = all, Enter = $defText"
        if ([string]::IsNullOrWhiteSpace($v)) { $chosen = @($Default) }
        elseif ($v.Trim() -eq 'a') { $chosen = $names }
        else {
            $chosen = [System.Collections.Generic.List[string]]::new()
            $ok = $true
            foreach ($tok in ($v -split '[,\s]+')) {
                if (-not $tok) { continue }
                if ($tok -match '^\d+$' -and [int]$tok -ge 1 -and [int]$tok -le $names.Count) { $chosen.Add($names[[int]$tok - 1]) }
                elseif ($names -contains $tok.ToLowerInvariant()) { $chosen.Add($tok.ToLowerInvariant()) }
                else { $ok = $false }
            }
            if (-not $ok) { Write-Warn 'Could not understand that.'; continue }
        }
        $chosen = @($chosen | Select-Object -Unique | Where-Object { -not $Unavailable[$_] })
        if ($chosen.Count -eq 0) { Write-Warn 'Pick at least one available audit.'; continue }
        return $chosen
    }
}

function Remove-UnavailableAudits {
    param([string[]]$Audits, $Unavailable)
    @($Audits | Where-Object { -not $Unavailable[$_] })
}

function New-AuditPlan {
    <#
    .SYNOPSIS
        Builds the plan: ordered map of repository name -> audits[].
    .DESCRIPTION
        Interactive modes:
          1  same audits for every selected repo
          2  choose audits repo by repo
          3  suggested by language (gitleaks everywhere, Node audits for JS/TS)
    #>
    param(
        $Repos,
        [string[]]$Audit,
        $Unavailable,
        [switch]$NonInteractive
    )
    $plan = [ordered]@{}

    if ($Audit -and $Audit.Count -gt 0) {
        $fixed = @(Remove-UnavailableAudits -Audits $Audit -Unavailable $Unavailable)
        if ($fixed.Count -eq 0) { throw 'None of the requested audits can run (missing tools).' }
        foreach ($r in $Repos) { $plan[$r.Name] = $fixed }
        return $plan
    }

    if ($NonInteractive) {
        foreach ($r in $Repos) { $plan[$r.Name] = @(Remove-UnavailableAudits -Audits (Get-SuggestedAudits $r) -Unavailable $Unavailable) }
        return $plan
    }

    $mode = Read-Menu -Title 'How should audits be assigned?' -Default 3 -Options @(
        'Same audits for every selected repository',
        'Choose audits repository by repository',
        'Suggested by language (recommended: gitleaks everywhere, Node audits for JS/TS repos)'
    )
    switch ($mode) {
        1 {
            $chosen = @(Read-AuditChoice -Default @('gitleaks') -Unavailable $Unavailable)
            foreach ($r in $Repos) { $plan[$r.Name] = $chosen }
        }
        2 {
            foreach ($r in $Repos) {
                Write-Host ""
                Write-Host "$($r.FullName)  [$(if ($r.Language) { $r.Language } else { 'unknown language' })]" -ForegroundColor White
                $default = @(Remove-UnavailableAudits -Audits (Get-SuggestedAudits $r) -Unavailable $Unavailable)
                $plan[$r.Name] = @(Read-AuditChoice -Default $default -Unavailable $Unavailable)
            }
        }
        default {
            foreach ($r in $Repos) { $plan[$r.Name] = @(Remove-UnavailableAudits -Audits (Get-SuggestedAudits $r) -Unavailable $Unavailable) }
        }
    }
    $plan
}

function Show-AuditPlan {
    param($Repos, $Plan)
    $Repos | ForEach-Object {
        [pscustomobject]@{
            Repository = $_.Name
            Language   = $_.Language
            Archived   = if ($_.Archived) { 'yes' } else { '' }
            Audits     = ($Plan[$_.Name] -join ', ')
        }
    } | Format-Table -AutoSize | Out-Host
    $counts = @{}
    foreach ($names in $Plan.Values) { foreach ($n in $names) { $counts[$n] = 1 + [int]$counts[$n] } }
    $summary = (Get-AuditNames | Where-Object { $counts[$_] } | ForEach-Object { "$_ x$($counts[$_])" }) -join ', '
    Write-Info "Total audit runs: $summary"
}

function Read-PlanFile {
    <# Loads a plan JSON (see docs/schemas/audit-plan.schema.json). Returns org, repo names, audits. #>
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "Plan file not found: $Path" }
    $p = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    $valid = Get-AuditNames
    $check = {
        param($list, $where)
        foreach ($a in @($list)) {
            if ($a -notin $valid) { throw "Plan file: unknown audit '$a' in $where. Valid: $($valid -join ', ')" }
        }
    }
    $defaults = @()
    if ($p.defaults.audits) { $defaults = @($p.defaults.audits); & $check $defaults 'defaults.audits' }
    $repos = [ordered]@{}
    if ($p.repos) {
        foreach ($prop in $p.repos.PSObject.Properties) {
            if (-not (Test-SafeName -Name $prop.Name -Kind Repo)) { throw "Plan file: invalid repository name '$($prop.Name)'" }
            $a = if ($prop.Value.audits) { @($prop.Value.audits) } else { $defaults }
            & $check $a "repos.$($prop.Name).audits"
            $repos[$prop.Name] = $a
        }
    }
    [pscustomobject]@{
        Org             = $p.org
        IncludeArchived = [bool]$p.includeArchived
        ScanUnlisted    = [bool]$p.scanUnlisted
        Defaults        = $defaults
        Repos           = $repos
    }
}

function Save-PlanFile {
    param([string]$Path, [string]$Owner, $Plan, [bool]$IncludeArchived)
    $repos = [ordered]@{}
    foreach ($k in $Plan.Keys) { $repos[$k] = [ordered]@{ audits = @($Plan[$k]) } }
    $doc = [ordered]@{
        '$schema'       = './docs/schemas/audit-plan.schema.json'
        org             = $Owner
        includeArchived = $IncludeArchived
        scanUnlisted    = $false
        defaults        = [ordered]@{ audits = @('gitleaks') }
        repos           = $repos
    }
    Write-JsonFile -Path $Path -Data $doc -Depth 6
}
