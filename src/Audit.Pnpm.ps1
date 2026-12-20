# Audit.Pnpm.ps1 - `pnpm audit` over every lockfile in a repository, with exact dependency paths.
# Requires Common.ps1, Extract.ps1.
#
# Lockfile strategy per project (cheapest, most accurate first):
#   1. pnpm-lock.yaml committed            -> audit as-is                       (LockSource = pnpm-lock.yaml)
#   2. package-lock.json / yarn.lock       -> `pnpm import`, then audit         (LockSource = import:<file>)
#   3. only package.json                   -> `pnpm install --lockfile-only`    (LockSource = generate:package.json)
# (3) resolves ranges to today's latest matching versions, so results describe what a fresh install
# would get, not necessarily what is deployed. The report marks this in the LockSource column.

function Disable-PackageManagerPin {
    <# Removes packageManager/devEngines from the temp copies so pnpm never tries to switch versions. #>
    param($Ctx)
    foreach ($rel in @($Ctx.Extracted | Where-Object { $_ -match '(^|/)package\.json$' })) {
        $path = Get-ExtractedPath -Ctx $Ctx -Rel $rel
        $text = [System.IO.File]::ReadAllText($path)
        if ($text -notmatch '"(packageManager|devEngines)"') { continue }
        try { $obj = $text | ConvertFrom-Json -AsHashtable -ErrorAction Stop } catch { continue }
        [void]$obj.Remove('packageManager')
        [void]$obj.Remove('devEngines')
        [System.IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $obj -Depth 64), [System.Text.UTF8Encoding]::new($false))
    }
}

function Test-CoveredByPnpmLock {
    <# A pnpm-lock.yaml covers its own folder, and its children only when it sits at a workspace root. #>
    param($Ctx, [string]$Dir)
    $lockDirs = @($Ctx.Extracted | Where-Object { $_ -match '(^|/)pnpm-lock\.yaml$' } | ForEach-Object { Get-RelativeDir $_ })
    foreach ($ld in $lockDirs) {
        if ($ld -eq $Dir) { return $true }
        $wsFile = if ($ld) { "$ld/pnpm-workspace.yaml" } else { 'pnpm-workspace.yaml' }
        $pkgRel = if ($ld) { "$ld/package.json" } else { 'package.json' }
        $isWs = ($Ctx.Extracted -contains $wsFile) -or [bool]($Ctx.Pkg[$pkgRel].workspaces)
        if ($isWs -and (Test-DirCovers -Parent $ld -Child $Dir)) { return $true }
    }
    $false
}

function Get-PnpmTargets {
    param($Ctx)
    $targets = [System.Collections.Generic.List[object]]::new()
    foreach ($l in @($Ctx.Extracted | Where-Object { $_ -match '(^|/)pnpm-lock\.yaml$' })) {
        $targets.Add([pscustomobject]@{ Dir = (Get-RelativeDir $l); Source = 'pnpm-lock.yaml' })
    }
    foreach ($root in (Get-ProjectRoots -Ctx $Ctx)) {
        if (Test-CoveredByPnpmLock -Ctx $Ctx -Dir $root.Dir) { continue }
        $locks = Get-LockfilesInDir -Ctx $Ctx -Dir $root.Dir
        $src = 'generate:package.json'
        if ($locks -contains 'package-lock.json') { $src = 'import:package-lock.json' }
        elseif ($locks -contains 'npm-shrinkwrap.json') { $src = 'import:npm-shrinkwrap.json' }
        elseif ($locks -contains 'yarn.lock') { $src = 'import:yarn.lock' }
        $targets.Add([pscustomobject]@{ Dir = $root.Dir; Source = $src })
    }
    $targets.ToArray()
}

function ConvertTo-PnpmRecords {
    param($Audit, $Ctx, [string]$SubPath, [string]$LockSource, [string]$RawFile)
    $records = [System.Collections.Generic.List[object]]::new()
    if (-not $Audit.advisories) { return $records.ToArray() }
    foreach ($prop in $Audit.advisories.PSObject.Properties) {
        $adv = $prop.Value
        $paths = [System.Collections.Generic.List[string]]::new()
        $versions = [System.Collections.Generic.List[string]]::new()
        foreach ($f in @($adv.findings)) {
            if ($f.version) { $versions.Add("$($f.version)") }
            foreach ($p in @($f.paths)) { if ($p) { $paths.Add("$p") } }
        }
        $patched = "$($adv.patched_versions)"
        $hint = ''
        if ($patched -and $patched -ne '<0.0.0') { $hint = '"{0}": "{1}"' -f $adv.module_name, $patched }
        $records.Add([pscustomobject][ordered]@{
                Repository         = $Ctx.Repo.FullName
                Branch             = $Ctx.Branch
                Archived           = $Ctx.Repo.Archived
                SubPath            = if ($SubPath) { $SubPath } else { '.' }
                LockSource         = $LockSource
                Severity           = "$($adv.severity)"
                Package            = $adv.module_name
                InstalledVersions  = (@($versions | Select-Object -Unique) -join ', ')
                Title              = $adv.title
                CVEs               = (@($adv.cves) -join ', ')
                GHSA               = $adv.github_advisory_id
                CWEs               = (@($adv.cwe) -join ', ')
                CVSS_Score         = $adv.cvss.score
                CVSS_Vector        = $adv.cvss.vectorString
                VulnerableVersions = $adv.vulnerable_versions
                PatchedVersions    = $patched
                OverrideHint       = $hint
                DependencyPaths    = (Join-Limited -Values ($paths | Select-Object -Unique) -Max 25)
                Recommendation     = ("$($adv.recommendation)" -replace "\r?\n", ' ')
                AdvisoryURL        = $adv.url
                RawReport          = $RawFile
            })
    }
    $records.ToArray()
}

function Invoke-PnpmAudit {
    <#
    Returns: @{ Status = ok|partial|na|error; Records; Targets; Note }
    Memoised on the context so the Next.js audit can reuse the advisories without a second registry round trip.
    #>
    param($Ctx)
    if ($Ctx.Cache.ContainsKey('pnpm')) { return $Ctx.Cache['pnpm'] }

    $result = [pscustomobject]@{ Status = 'ok'; Records = @(); Targets = @(); Note = '' }
    $Ctx.Cache['pnpm'] = $result

    if (-not ($Ctx.Pkg.Count)) {
        $result.Status = 'na'; $result.Note = 'No package.json on the default branch.'
        return $result
    }

    Disable-PackageManagerPin -Ctx $Ctx
    $env:NO_UPDATE_NOTIFIER = '1'
    $env:npm_config_update_notifier = 'false'

    $records = [System.Collections.Generic.List[object]]::new()
    $targetInfo = [System.Collections.Generic.List[object]]::new()
    $targets = @(Get-PnpmTargets -Ctx $Ctx)
    $index = 0

    foreach ($t in $targets) {
        $index++
        $dirAbs = if ($t.Dir) { Get-ExtractedPath -Ctx $Ctx -Rel $t.Dir } else { $Ctx.WorkDir }
        $label = if ($t.Dir) { $t.Dir } else { '.' }
        $info = [pscustomobject]@{ SubPath = $label; LockSource = $t.Source; Advisories = 0; Error = '' }
        $targetInfo.Add($info)
        Write-Info "pnpm audit [$label] ($($t.Source))"

        # Make sure a pnpm-lock.yaml exists in $dirAbs
        $lockPath = Join-Path $dirAbs 'pnpm-lock.yaml'
        if ($t.Source -like 'import:*') {
            $imp = Invoke-Native -File 'pnpm' -Arguments @('import') -WorkingDirectory $dirAbs
            if ($imp.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $lockPath)) {
                Write-Warn "pnpm import failed for [$label]; falling back to generating a lockfile from package.json."
                $info.LockSource = 'generate:package.json'
            }
        }
        if ($info.LockSource -like 'generate:*') {
            $gen = Invoke-Native -File 'pnpm' -Arguments @('install', '--lockfile-only', '--ignore-scripts', '--no-frozen-lockfile') -WorkingDirectory $dirAbs
            if ($gen.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $lockPath)) {
                $info.Error = 'Could not create a lockfile: ' + (($gen.StdErr + ' ' + $gen.StdOut).Trim() -replace '\s+', ' ')
                if ($info.Error.Length -gt 300) { $info.Error = $info.Error.Substring(0, 300) }
                Write-Warn $info.Error
                continue
            }
        }

        $auditArgs = @('audit', '--json')
        if ($Ctx.Options.ProdOnly) { $auditArgs += '--prod' }
        $aud = Invoke-Native -File 'pnpm' -Arguments $auditArgs -WorkingDirectory $dirAbs

        $rawName = "pnpm-audit_$index.json"
        if (-not (Test-Path -LiteralPath $Ctx.ReportDir)) { New-Item -ItemType Directory -Force -Path $Ctx.ReportDir | Out-Null }
        [System.IO.File]::WriteAllText((Join-Path $Ctx.ReportDir $rawName), $aud.StdOut, [System.Text.UTF8Encoding]::new($false))

        $parsed = $null
        try { $parsed = $aud.StdOut | ConvertFrom-Json -ErrorAction Stop } catch { }
        if (-not $parsed) {
            $info.Error = 'pnpm audit returned no parseable JSON: ' + ($aud.StdErr -replace '\s+', ' ')
            if ($info.Error.Length -gt 300) { $info.Error = $info.Error.Substring(0, 300) }
            Write-Warn $info.Error
            continue
        }
        if ($parsed.error) {
            $info.Error = "pnpm audit error: $($parsed.error.code) $($parsed.error.message)"
            Write-Warn $info.Error
            continue
        }
        $recs = @(ConvertTo-PnpmRecords -Audit $parsed -Ctx $Ctx -SubPath $t.Dir -LockSource $info.LockSource -RawFile $rawName)
        $info.Advisories = $recs.Count
        foreach ($r in $recs) { $records.Add($r) }
    }

    $failed = @($targetInfo | Where-Object { $_.Error }).Count
    $result.Records = @($records)
    $result.Targets = @($targetInfo)
    if ($targetInfo.Count -eq 0) { $result.Status = 'na'; $result.Note = 'Nothing to audit.' }
    elseif ($failed -eq $targetInfo.Count) { $result.Status = 'error'; $result.Note = (@($targetInfo | ForEach-Object { $_.Error }) -join ' || ') }
    elseif ($failed -gt 0) { $result.Status = 'partial'; $result.Note = "$failed of $($targetInfo.Count) lockfiles failed." }
    $result
}
