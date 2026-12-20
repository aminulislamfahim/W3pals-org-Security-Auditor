# Audit engine: per-repository preparation, isolated scanning, and organization-level scanners.
# Nothing here writes to GitHub: only `gh repo list`, `gh repo clone` (read) and `git` read operations are used.

function New-RepositoryRun {
    <# Mirrors the repository (read only), lists files, detects technologies. No scanner runs here. #>
    param([Parameter(Mandatory)]$Org, [Parameter(Mandatory)]$Repo, [Parameter(Mandatory)][string]$MirrorRoot, [switch]$SkipUpdate)
    $run = [pscustomobject]@{
        Org = $Org; Repo = $Repo; Branch = $Repo.Branch; Commit = $null; MirrorPath = $null; Files = @(); Empty = $false
        Tech = $null; TextCache = @{}; Cache = @{}; Error = $null
    }
    if (-not $Repo.Branch) { $run.Empty = $true; $run.Tech = Get-TechnologyProfile -Detected @(); return $run }
    try {
        $run.MirrorPath = Sync-Mirror -Repo $Repo -MirrorRoot $MirrorRoot -SkipUpdate:$SkipUpdate
        $ref = "refs/heads/$($Repo.Branch)"
        $sha = Invoke-Native -File 'git' -Arguments @('-C', $run.MirrorPath, 'rev-parse', $ref)
        if ($sha.ExitCode -eq 0) { $run.Commit = $sha.StdOut.Trim() }
        $ls = Invoke-Native -File 'git' -Arguments @('-C', $run.MirrorPath, '-c', 'core.quotepath=false', 'ls-tree', '-r', '--name-only', $ref)
        if ($ls.ExitCode -ne 0) { throw "git ls-tree failed: $($ls.StdErr)" }
        $run.Files = @($ls.StdOut -split "`n" | ForEach-Object { $_.TrimEnd("`r") } | Where-Object { $_ })
        $run.Tech = Get-TechnologyProfile -Detected @(Get-RepositoryTechnologies -Run $run)
    }
    catch { $run.Error = $_.Exception.Message; $run.Tech = Get-TechnologyProfile -Detected @() }
    $run
}

function Get-RepositorySource {
    <# Shallow checkout of the default branch from the local mirror. Hooks and symlinks are disabled; .git is removed afterwards. #>
    param($Run, [Parameter(Mandatory)][string]$Dest)
    $hooks = "$Dest.nohooks"
    New-Item -ItemType Directory -Force -Path $hooks | Out-Null
    $url = ([System.Uri]::new($Run.MirrorPath)).AbsoluteUri
    $r = Invoke-Native -File 'git' -Arguments @(
        '-c', 'core.symlinks=false', '-c', "core.hooksPath=$hooks", '-c', 'protocol.file.allow=always', '-c', 'core.fsmonitor=false',
        'clone', '--depth', '1', '--no-tags', '--single-branch', '--branch', $Run.Branch, '--quiet', $url, $Dest)
    if ($r.ExitCode -ne 0) { throw "git clone from mirror failed: $($r.StdErr)" }
    Remove-DirectorySafe -Path (Join-Path $Dest '.git')
    Remove-DirectorySafe -Path $hooks
    $Dest
}

function Get-CategoryFolder { param([string]$Category) $Category.ToLowerInvariant() }

function Invoke-RepositoryScan {
    <#
    .OUTPUT
        RepoResult: Repository, Commit, Status (complete|incomplete|empty|error), Tech, Scanners[] (ScannerResult), Findings[]
    #>
    param(
        [Parameter(Mandatory)]$Run, [Parameter(Mandatory)]$Entries, [Parameter(Mandatory)]$Scan,
        [Parameter(Mandatory)][hashtable]$Availability, [Parameter(Mandatory)][string]$RepoReportDir
    )
    $results = [System.Collections.Generic.List[object]]::new()
    $repoResult = [pscustomobject]@{ Repository = $Run.Repo.Name; FullName = $Run.Repo.FullName; Url = $Run.Repo.Url; Archived = $Run.Repo.Archived; Branch = $Run.Branch; Commit = $Run.Commit; Status = 'complete'; Note = ''; Tech = $Run.Tech; Scanners = @(); Findings = @(); Seconds = 0.0 }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    New-Item -ItemType Directory -Force -Path $RepoReportDir | Out-Null

    if ($Run.Empty) { $repoResult.Status = 'empty'; $repoResult.Note = 'Repository has no default branch (empty).'; return $repoResult }
    if ($Run.Error) { $repoResult.Status = 'error'; $repoResult.Note = "Could not prepare repository: $(Protect-Text $Run.Error 200)"; return $repoResult }

    $planned = @($Entries | Where-Object Status -eq 'planned')
    foreach ($e in @($Entries | Where-Object Status -ne 'planned')) {
        $results.Add((New-ScannerResult -Scanner $e.Scanner -Status $e.Status -Reason $e.Reason -Availability $Availability[$e.Scanner.id]))
    }

    $needsSource = @($planned | Where-Object { $_.Scanner.runMode -in 'source', 'perLockfileDir', 'perTargetFile', 'classDir' }).Count -gt 0
    $srcDir = $null
    try {
        if ($needsSource) {
            $srcDir = Join-Path $Scan.TempRoot "src-$($Run.Repo.Name)"
            Remove-DirectorySafe -Path $srcDir
            [void](Get-RepositorySource -Run $Run -Dest $srcDir)
        }
        foreach ($e in $planned) {
            $s = $e.Scanner
            Write-Info ("{0,-18} running..." -f $s.id)
            $outDir = Join-Path (Join-Path $RepoReportDir (Get-CategoryFolder $s.category)) $s.id
            try { $r = Invoke-Scanner -Scanner $s -Availability $Availability[$s.id] -Run $Run -Scan $Scan -SourceDir $srcDir -OutDir $outDir }
            catch { $r = New-ScannerResult -Scanner $s -Status 'failed' -Reason "unexpected error: $(Protect-Text $_.Exception.Message 200)" -Availability $Availability[$s.id] }
            Export-ScannerReport -Result $r -Dir $outDir
            $color = switch ($r.Status) { 'success' { 'Green' } 'success_with_findings' { 'Yellow' } 'not_applicable' { 'DarkGray' } default { 'Red' } }
            Write-Host ("    {0,-18} {1,-22} {2} finding(s){3}" -f $s.id, $r.Status, $r.Findings.Count, $(if ($r.Reason) { " - $($r.Reason)" } else { '' })) -ForegroundColor $color
            $results.Add($r)
        }
    }
    catch { $repoResult.Status = 'error'; $repoResult.Note = "Repository scan aborted: $(Protect-Text $_.Exception.Message 200)" }
    finally {
        if ($srcDir) { Remove-DirectorySafe -Path $srcDir }
        if ($Run.Cache.ContainsKey('classic')) { Remove-DirectorySafe -Path $Run.Cache['classic'].WorkDir }
    }
    $repoResult.Scanners = $results.ToArray()
    $repoResult.Findings = @($results | ForEach-Object { $_.Findings } | Where-Object { $_ })
    if ($repoResult.Status -eq 'complete' -and @($results | Where-Object { $_.Status -in 'failed', 'timed_out', 'not_installed' }).Count -gt 0) { $repoResult.Status = 'incomplete' }
    $repoResult.Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    $repoResult
}

function Invoke-OrganizationScanners {
    <# Runs organization-level scanners (runMode 'org', e.g. Legitify) once. Returns ScannerResult[]. #>
    param($Registry, [hashtable]$Availability, [string[]]$Ids, $Org, $Scan, [string]$ReportDir)
    foreach ($s in @($Registry | Where-Object { $_.runMode -eq 'org' -and $_.id -in $Ids })) {
        $av = $Availability[$s.id]
        if (-not $av.Available) { New-ScannerResult -Scanner $s -Status 'not_installed' -Reason $av.Reason -Availability $av; continue }
        if (-not $Scan.GitHubToken) { New-ScannerResult -Scanner $s -Status 'skipped' -Reason 'no GitHub token available from gh auth' -Availability $av; continue }
        $fake = [pscustomobject]@{ Org = $Org; Repo = [pscustomobject]@{ Name = '(organization)'; FullName = $Org; Url = "https://github.com/$Org" }; Branch = $null; Commit = $null; MirrorPath = $null; Files = @(); Tech = [pscustomobject]@{ PrimaryLanguage = $null; Framework = $null; Ids = @() }; Cache = @{}; TextCache = @{} }
        $outDir = Join-Path (Join-Path $ReportDir 'github') $s.id
        $r = $null
        try {
            $s2 = $s | ConvertTo-Json -Depth 10 | ConvertFrom-Json
            $s2.runMode = 'source'
            $r = Invoke-Scanner -Scanner $s2 -Availability $av -Run $fake -Scan $Scan -SourceDir $ReportDir -OutDir $outDir
        }
        catch { $r = New-ScannerResult -Scanner $s -Status 'failed' -Reason "unexpected error: $(Protect-Text $_.Exception.Message 200)" -Availability $av }
        Export-ScannerReport -Result $r -Dir $outDir
        $r
    }
}

function New-ScanContext {
    param([Parameter(Mandatory)][string]$TempRoot, [bool]$AdvisoryNetwork = $true, [bool]$WantToken = $false)
    $token = $null
    if ($WantToken) {
        $t = Invoke-Native -File 'gh' -Arguments @('auth', 'token')
        if ($t.ExitCode -eq 0) { $token = $t.StdOut.Trim() }
    }
    New-Item -ItemType Directory -Force -Path $TempRoot | Out-Null
    [pscustomobject]@{
        Id = [guid]::NewGuid().ToString(); Timestamp = (Get-Date).ToUniversalTime().ToString('o')
        TempRoot = $TempRoot; AdvisoryNetwork = $AdvisoryNetwork; GitHubToken = $token
    }
}
