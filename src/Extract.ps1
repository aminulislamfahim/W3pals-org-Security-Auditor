# Extract.ps1 - pull only manifests/lockfiles/config out of a bare mirror (no node_modules, no full checkout).
# Requires Common.ps1.

$script:ManifestPattern = '(^|/)(package\.json|pnpm-lock\.yaml|pnpm-workspace\.yaml|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|\.nvmrc|\.node-version|\.tool-versions|next\.config\.(js|mjs|cjs|ts)|middleware\.(js|ts)|vercel\.json|Dockerfile[^/]*)$|^\.github/workflows/[^/]+\.ya?ml$'
$script:ManifestExclude = '(^|/)(node_modules|\.next|dist|build|vendor|\.yarn)/'
$script:EnvFilePattern = '(^|/)\.env(\.[^/]+)?$'
$script:EnvFileSafeSuffix = '\.(example|sample|template|dist|defaults)$'

function New-RepoContext {
    <# Per-repository state shared by all audit modules. #>
    param($Repo, [string]$MirrorPath, [string]$WorkDir, [string]$ReportDir, $Options)
    [pscustomobject]@{
        Repo       = $Repo
        Branch     = $Repo.Branch
        MirrorPath = $MirrorPath
        WorkDir    = $WorkDir
        ReportDir  = $ReportDir
        Options    = $Options
        AllFiles   = @()                                     # every path on the default branch
        Extracted  = @()                                     # relative paths written to WorkDir
        Pkg        = @{}                                     # rel path -> parsed package.json (or $null)
        Cache      = @{}                                     # memoised audit results (pnpm)
    }
}

function Export-RepoManifests {
    <#
    .SYNOPSIS
        Reads the default-branch tree from the mirror and writes matching files into WorkDir.
    .DESCRIPTION
        Uses git ls-tree + git show, so the mirror's index and HEAD are never touched.
        package.json files are also parsed into $Ctx.Pkg (original content, before any pnpm-specific patching).
    #>
    param($Ctx)

    $ref = "refs/heads/$($Ctx.Branch)"
    $ls = Invoke-Native -File 'git' -Arguments @('-C', $Ctx.MirrorPath, '-c', 'core.quotepath=false', 'ls-tree', '-r', '--name-only', $ref)
    if ($ls.ExitCode -ne 0) { throw "git ls-tree failed on $ref : $($ls.StdErr)" }
    $Ctx.AllFiles = @($ls.StdOut -split "`n" | ForEach-Object { $_.TrimEnd("`r") } | Where-Object { $_ })

    $pattern = $script:ManifestPattern
    if ($Ctx.Options.UseRepoNpmrc) { $pattern = $pattern -replace '\|vercel', '|\.npmrc|vercel' }

    $wanted = @($Ctx.AllFiles | Where-Object {
            $_ -match $pattern -and $_ -notmatch $script:ManifestExclude -and $_ -notmatch '(^|/)\.\.(/|$)'
        })
    if ($wanted.Count -gt $Ctx.Options.MaxManifests) {
        Write-Warn "$($wanted.Count) manifest files found; keeping the $($Ctx.Options.MaxManifests) shallowest."
        $wanted = @($wanted | Sort-Object { ($_ -split '/').Count } | Select-Object -First $Ctx.Options.MaxManifests)
    }

    $written = [System.Collections.Generic.List[string]]::new()
    foreach ($rel in $wanted) {
        $blob = Invoke-Native -File 'git' -Arguments @('-C', $Ctx.MirrorPath, 'show', "${ref}:${rel}")
        if ($blob.ExitCode -ne 0) { continue }
        $dest = Join-Path $Ctx.WorkDir ($rel -replace '/', [System.IO.Path]::DirectorySeparatorChar)
        $destDir = Split-Path -Parent $dest
        if (-not (Test-Path -LiteralPath $destDir)) { New-Item -ItemType Directory -Force -Path $destDir | Out-Null }
        [System.IO.File]::WriteAllText($dest, $blob.StdOut, [System.Text.UTF8Encoding]::new($false))
        $written.Add($rel)
        if ($rel -match '(^|/)package\.json$') {
            try { $Ctx.Pkg[$rel] = $blob.StdOut | ConvertFrom-Json -ErrorAction Stop }
            catch { $Ctx.Pkg[$rel] = $null }
        }
    }
    $Ctx.Extracted = @($written)
}

function Get-ExtractedPath {
    param($Ctx, [string]$Rel)
    Join-Path $Ctx.WorkDir ($Rel -replace '/', [System.IO.Path]::DirectorySeparatorChar)
}

function Read-ExtractedText {
    param($Ctx, [string]$Rel)
    $p = Get-ExtractedPath -Ctx $Ctx -Rel $Rel
    if (Test-Path -LiteralPath $p) { return [System.IO.File]::ReadAllText($p) }
    ''
}

function Get-ProjectRoots {
    <#
    Topmost directories that own a package.json. A directory covers its children only when it is a
    workspace root (pnpm-workspace.yaml or "workspaces" in package.json); otherwise each package.json
    directory is its own project.
    #>
    param($Ctx)
    $dirs = @($Ctx.Pkg.Keys | ForEach-Object { Get-RelativeDir $_ } | Sort-Object { $_.Length })
    $picked = [System.Collections.Generic.List[object]]::new()
    foreach ($d in $dirs) {
        $covered = $false
        foreach ($p in $picked) {
            if ($p.IsWorkspaceRoot -and (Test-DirCovers -Parent $p.Dir -Child $d)) { $covered = $true; break }
        }
        if ($covered) { continue }
        $pkgRel = if ($d) { "$d/package.json" } else { 'package.json' }
        $wsFile = if ($d) { "$d/pnpm-workspace.yaml" } else { 'pnpm-workspace.yaml' }
        $isWs = ($Ctx.Extracted -contains $wsFile) -or [bool]($Ctx.Pkg[$pkgRel].workspaces)
        $picked.Add([pscustomobject]@{ Dir = $d; PackageJson = $pkgRel; IsWorkspaceRoot = $isWs })
    }
    $picked.ToArray()
}

function Get-LockfilesInDir {
    param($Ctx, [string]$Dir)
    $names = 'pnpm-lock.yaml', 'package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock'
    @($names | Where-Object { $Ctx.Extracted -contains $(if ($Dir) { "$Dir/$_" } else { $_ }) })
}

function Test-HasAnyLockfileCovering {
    <# True when this directory or any ancestor directory has a lockfile. #>
    param($Ctx, [string]$Dir)
    $lockDirs = @($Ctx.Extracted | Where-Object { $_ -match '(^|/)(pnpm-lock\.yaml|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock)$' } | ForEach-Object { Get-RelativeDir $_ })
    foreach ($ld in $lockDirs) { if (Test-DirCovers -Parent $ld -Child $Dir) { return $true } }
    $false
}

function Get-EnvFilesCommitted {
    param($Ctx)
    @($Ctx.AllFiles | Where-Object { $_ -match $script:EnvFilePattern -and $_ -notmatch $script:EnvFileSafeSuffix -and $_ -notmatch $script:ManifestExclude })
}
