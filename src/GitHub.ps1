# GitHub.ps1 - owner discovery, repository listing/selection, mirror sync.
# Requires Common.ps1.

#region Owners and repositories -------------------------------------------------

function Get-AvailableOwners {
    <# Your own login plus every org you belong to. Best effort: returns @() on failure. #>
    $owners = [System.Collections.Generic.List[string]]::new()
    $me = Invoke-Native -File 'gh' -Arguments @('api', 'user', '--jq', '.login')
    if ($me.ExitCode -eq 0 -and $me.StdOut.Trim()) { $owners.Add($me.StdOut.Trim()) }
    $orgs = Invoke-Native -File 'gh' -Arguments @('api', 'user/orgs', '--paginate', '--jq', '.[].login')
    if ($orgs.ExitCode -eq 0 -and $orgs.StdOut) {
        foreach ($line in ($orgs.StdOut -split "`n")) {
            if ($line.Trim()) { $owners.Add($line.Trim()) }
        }
    }
    $owners.ToArray()
}

function Read-OwnerInteractive {
    $owners = @(Get-AvailableOwners)
    if ($owners.Count -gt 0) {
        $options = @($owners) + @('Type another organization or user')
        $choice = Read-Menu -Title 'Which GitHub organization (or user) do you want to audit?' -Options $options -Default 1
        if ($choice -le $owners.Count) { return $owners[$choice - 1] }
    }
    while ($true) {
        $typed = Read-Text -Prompt 'GitHub organization or user name'
        if ($typed -and (Test-SafeName -Name $typed -Kind Owner)) { return $typed }
        Write-Warn 'Names may contain letters, digits and hyphens only.'
    }
}

function Get-OwnerRepos {
    <# Lists repositories with the metadata used for selection and default audit suggestions. #>
    param([Parameter(Mandatory)][string]$Owner, [int]$Limit = 1000)
    $fields = 'name,nameWithOwner,description,visibility,isArchived,isFork,primaryLanguage,pushedAt,defaultBranchRef,diskUsage,url'
    $r = Invoke-Native -File 'gh' -Arguments @('repo', 'list', $Owner, '--limit', "$Limit", '--json', $fields)
    if ($r.ExitCode -ne 0) { throw "gh repo list failed for '$Owner': $($r.StdErr)" }
    $raw = @($r.StdOut | ConvertFrom-Json)
    $repos = [System.Collections.Generic.List[object]]::new()
    $idx = 0
    foreach ($x in ($raw | Sort-Object { $_.name.ToLowerInvariant() })) {
        if (-not (Test-SafeName -Name $x.name -Kind Repo)) {
            Write-Warn "Skipping repository with unexpected name: $($x.name)"
            continue
        }
        $idx++
        $pushed = $null
        if ($x.pushedAt) { $pushed = [datetime]$x.pushedAt }
        $repos.Add([pscustomobject]@{
                Index       = $idx
                Name        = $x.name
                FullName    = $x.nameWithOwner
                Description = $x.description
                Visibility  = "$($x.visibility)".ToLowerInvariant()
                Archived    = [bool]$x.isArchived
                Fork        = [bool]$x.isFork
                Language    = $x.primaryLanguage.name
                PushedAt    = $pushed
                SizeKB      = [int]$x.diskUsage
                Branch      = $x.defaultBranchRef.name
                Url         = $x.url
            })
    }
    $repos.ToArray()
}

function Show-RepoTable {
    param($Repos)
    $Repos | Select-Object `
    @{ n = '#'; e = { $_.Index } }, `
        Name, `
    @{ n = 'Visibility'; e = { $_.Visibility } }, `
    @{ n = 'Archived'; e = { if ($_.Archived) { 'yes' } else { '' } } }, `
    @{ n = 'Fork'; e = { if ($_.Fork) { 'yes' } else { '' } } }, `
    @{ n = 'Language'; e = { $_.Language } }, `
    @{ n = 'Last push'; e = { if ($_.PushedAt) { $_.PushedAt.ToString('yyyy-MM-dd') } else { '-' } } }, `
    @{ n = 'Size MB'; e = { [math]::Round($_.SizeKB / 1024, 1) } }, `
    @{ n = 'Branch'; e = { if ($_.Branch) { $_.Branch } else { '(empty)' } } } |
        Format-Table -AutoSize | Out-Host
    $archived = @($Repos | Where-Object Archived).Count
    $empty = @($Repos | Where-Object { -not $_.Branch }).Count
    Write-Info "$($Repos.Count) repositories ($archived archived, $empty empty)."
}

function Select-Repos {
    <#
    .SYNOPSIS
        Interactive repository selection.
    .DESCRIPTION
        Comma-separated tokens, unioned together:
          all | all+archived | 1,3,5-9 | name:text | lang:Language
    #>
    param($Repos, [switch]$IncludeArchived)

    Write-Host ""
    Write-Host 'Select repositories (comma-separated, combine freely):' -ForegroundColor White
    Write-Host '  all             every non-archived repository'
    Write-Host '  all+archived    every repository, archived included'
    Write-Host '  1,3,5-9         by number from the table'
    Write-Host '  name:text       repository name contains text'
    Write-Host '  lang:Language   primary language equals Language (e.g. lang:TypeScript)'

    while ($true) {
        $text = Read-Host 'Selection'
        if ([string]::IsNullOrWhiteSpace($text)) { Write-Warn 'Enter a selection.'; continue }
        $picked = [System.Collections.Generic.SortedDictionary[int, object]]::new()
        $valid = $true
        foreach ($tok in ($text -split ',')) {
            $t = $tok.Trim()
            if (-not $t) { continue }
            switch -Regex ($t) {
                '^all\+archived$' { foreach ($r in $Repos) { $picked[$r.Index] = $r } }
                '^all$' { foreach ($r in $Repos) { if ($IncludeArchived -or -not $r.Archived) { $picked[$r.Index] = $r } } }
                '^name:(.+)$' { $q = $Matches[1]; foreach ($r in $Repos) { if ($r.Name -like "*$q*") { $picked[$r.Index] = $r } } }
                '^lang:(.+)$' { $q = $Matches[1]; foreach ($r in $Repos) { if ($r.Language -eq $q) { $picked[$r.Index] = $r } } }
                '^\d+(-\d+)?$' {
                    $list = ConvertTo-IndexList -Text $t -Max $Repos.Count
                    if ($null -eq $list) { $valid = $false } else { foreach ($n in $list) { $picked[$n] = $Repos[$n - 1] } }
                }
                default { $valid = $false }
            }
        }
        if (-not $valid) { Write-Warn "Could not understand '$text'."; continue }
        $selected = @($picked.Values)
        if ($selected.Count -eq 0) { Write-Warn 'Nothing matched.'; continue }
        return $selected
    }
}

#endregion

#region Mirrors -----------------------------------------------------------------

function Sync-Mirror {
    <# Creates or updates a bare --mirror clone (full history, all refs). Returns the mirror path. #>
    param($Repo, [Parameter(Mandatory)][string]$MirrorRoot, [switch]$SkipUpdate)
    $path = Join-Path $MirrorRoot "$($Repo.Name).git"
    if (Test-Path -LiteralPath $path) {
        if ($SkipUpdate) { Write-Info 'Using existing mirror (update skipped).'; return $path }
        Write-Info 'Updating mirror...'
        $r = Invoke-Native -File 'git' -Arguments @('-C', $path, 'remote', 'update', '--prune')
        if ($r.ExitCode -ne 0) { throw "git remote update failed: $($r.StdErr)" }
    }
    else {
        Write-Info 'Cloning mirror (first time)...'
        $r = Invoke-Native -File 'gh' -Arguments @('repo', 'clone', $Repo.FullName, $path, '--', '--mirror', '--quiet')
        if ($r.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $path)) { throw "gh repo clone failed: $($r.StdErr)" }
    }
    $path
}

#endregion
