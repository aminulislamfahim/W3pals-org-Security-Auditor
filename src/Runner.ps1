# Runner.ps1 - runs the planned audits for ONE repository and writes its per-repo JSON files.
# Requires every other module.

function Invoke-RepoAudit {
    <#
    .OUTPUTS
        Result object: Repo, Audits, Status (per audit), Pnpm[], Secrets[], Findings[], NextVersion, Notes[], Seconds
    #>
    param(
        $Repo,
        [string[]]$Audits,
        [string]$MirrorRoot,
        [string]$TempRoot,
        [string]$RepoReportDir,
        $Options
    )
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $res = [pscustomobject]@{
        Repo        = $Repo
        Audits      = @($Audits)
        Status      = [ordered]@{ pnpm = 'not-requested'; gitleaks = 'not-requested'; nodejs = 'not-requested'; nextjs = 'not-requested' }
        Pnpm        = @()
        Secrets     = @()
        Findings    = @()
        NextVersion = ''
        Notes       = [System.Collections.Generic.List[string]]::new()
        Seconds     = 0
    }
    foreach ($a in $Audits) { $res.Status[$a] = 'pending' }
    $workDir = Join-Path $TempRoot $Repo.Name

    try {
        if (-not $Repo.Branch) {
            foreach ($a in $Audits) { $res.Status[$a] = 'na' }
            $res.Notes.Add('Empty repository (no default branch).')
            return $res
        }
        if (-not (Test-Path -LiteralPath $RepoReportDir)) { New-Item -ItemType Directory -Force -Path $RepoReportDir | Out-Null }

        $mirror = Sync-Mirror -Repo $Repo -MirrorRoot $MirrorRoot -SkipUpdate:([bool]$Options.SkipUpdate)
        $ctx = New-RepoContext -Repo $Repo -MirrorPath $mirror -WorkDir $workDir -ReportDir $RepoReportDir -Options $Options

        $needsManifests = @($Audits | Where-Object { $_ -in 'pnpm', 'nodejs', 'nextjs' }).Count -gt 0
        if ($needsManifests) {
            New-Item -ItemType Directory -Force -Path $workDir | Out-Null
            Write-Info 'Extracting manifests from mirror...'
            Export-RepoManifests -Ctx $ctx
            Write-Info "$($ctx.Extracted.Count) manifest/config files extracted."
        }

        # ---- pnpm -------------------------------------------------------------
        if ($Audits -contains 'pnpm') {
            try {
                $r = Invoke-PnpmAudit -Ctx $ctx
                $res.Status['pnpm'] = $r.Status
                $res.Pnpm = @($r.Records)
                if ($r.Note) { $res.Notes.Add("pnpm: $($r.Note)") }
                if ($r.Targets.Count -gt 0) {
                    $generated = @($r.Targets | Where-Object { $_.LockSource -like 'generate:*' -and -not $_.Error }).Count
                    if ($generated -gt 0) { $res.Notes.Add("pnpm: $generated lockfile(s) generated from package.json (versions resolved today, not necessarily deployed).") }
                }
                Write-Info "pnpm: $($res.Pnpm.Count) advisories ($($r.Status))"
            }
            catch { $res.Status['pnpm'] = 'error'; $res.Notes.Add("pnpm: $($_.Exception.Message)"); Write-Fail "pnpm audit failed: $($_.Exception.Message)" }
        }

        # ---- gitleaks ---------------------------------------------------------
        if ($Audits -contains 'gitleaks') {
            try {
                Write-Info 'gitleaks: scanning full history...'
                $r = Invoke-GitleaksAudit -Ctx $ctx
                $res.Status['gitleaks'] = $r.Status
                $res.Secrets = @($r.Records)
                if ($r.Note) { $res.Notes.Add("gitleaks: $($r.Note)") }
                Write-Info "gitleaks: $($res.Secrets.Count) findings ($($r.Status))"
            }
            catch { $res.Status['gitleaks'] = 'error'; $res.Notes.Add("gitleaks: $($_.Exception.Message)"); Write-Fail "gitleaks failed: $($_.Exception.Message)" }
        }

        # ---- nodejs -----------------------------------------------------------
        if ($Audits -contains 'nodejs') {
            try {
                $r = Invoke-NodeJsAudit -Ctx $ctx
                $res.Status['nodejs'] = $r.Status
                $res.Findings = @($res.Findings) + @($r.Records)
                if ($r.Status -eq 'na') { $res.Notes.Add("nodejs: $($r.Note)") }
                Write-Info "nodejs: $(@($r.Records).Count) findings ($($r.Status))"
                Write-JsonFile -Path (Join-Path $RepoReportDir 'nodejs.json') -Data @($r.Records)
            }
            catch { $res.Status['nodejs'] = 'error'; $res.Notes.Add("nodejs: $($_.Exception.Message)"); Write-Fail "nodejs audit failed: $($_.Exception.Message)" }
        }

        # ---- nextjs -----------------------------------------------------------
        if ($Audits -contains 'nextjs') {
            try {
                $r = Invoke-NextJsAudit -Ctx $ctx
                $res.Status['nextjs'] = $r.Status
                $res.NextVersion = $r.Version
                $res.Findings = @($res.Findings) + @($r.Records)
                if ($r.Note) { $res.Notes.Add("nextjs: $($r.Note)") }
                Write-Info "nextjs: $(@($r.Records).Count) findings ($($r.Status))"
                Write-JsonFile -Path (Join-Path $RepoReportDir 'nextjs.json') -Data @($r.Records)
            }
            catch { $res.Status['nextjs'] = 'error'; $res.Notes.Add("nextjs: $($_.Exception.Message)"); Write-Fail "nextjs audit failed: $($_.Exception.Message)" }
        }
    }
    catch {
        foreach ($a in $Audits) { if ($res.Status[$a] -eq 'pending') { $res.Status[$a] = 'error' } }
        $res.Notes.Add("repository: $($_.Exception.Message)")
        Write-Fail "$($Repo.FullName): $($_.Exception.Message)"
    }
    finally {
        if (Test-Path -LiteralPath $workDir) { Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue }
        $res.Seconds = $sw.Elapsed.TotalSeconds
        try {
            if (Test-Path -LiteralPath $RepoReportDir) {
                Write-JsonFile -Path (Join-Path $RepoReportDir 'result.json') -Depth 8 -Data ([ordered]@{
                        schemaVersion = '1.0'
                        repository    = $Repo.FullName
                        branch        = $Repo.Branch
                        archived      = $Repo.Archived
                        audits        = @($Audits)
                        status        = $res.Status
                        seconds       = [math]::Round($res.Seconds, 1)
                        notes         = @($res.Notes)
                        pnpm          = @($res.Pnpm)
                        gitleaks      = @($res.Secrets)
                        findings      = @($res.Findings)
                    })
            }
        }
        catch { }
    }
    $res
}
