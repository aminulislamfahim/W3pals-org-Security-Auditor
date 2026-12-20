# Tool installation and updates. Independent of the audit engine. Nothing is installed without confirmation.
# Installer command construction is data driven (config/scanner-registry.json -> installers).
# NOTE: these installer commands were written from documentation and have NOT been executed during development.

function Get-HostOs {
    if ($IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop') { 'windows' } elseif ($IsMacOS) { 'macos' } else { 'linux' }
}

function Test-CommandAvailable { param([string]$Name) [bool](Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue) }

function Get-InstallerPlan {
    <# Picks the first installer in preference order whose package manager exists on this machine. #>
    param([Parameter(Mandatory)]$Scanner, [switch]$Upgrade)
    if ($Scanner.builtin) { return [pscustomobject]@{ Kind = 'builtin'; Command = $null; Arguments = @(); Note = 'built in' } }
    $tools = Get-ToolsDir
    $inst = $Scanner.installers
    $has = { param($k) $null -ne $inst.PSObject.Properties[$k] }
    if ((& $has 'bundled')) { return [pscustomobject]@{ Kind = 'bundled'; Command = $null; Arguments = @(); Note = "ships with $($inst.bundled.with)" } }
    if ((& $has 'pipx') -and (Test-CommandAvailable 'pipx')) {
        $verb = if ($Upgrade) { 'upgrade' } else { 'install' }
        return [pscustomobject]@{ Kind = 'pipx'; Command = 'pipx'; Arguments = @($verb, $inst.pipx.package); Env = @{}; Note = '' }
    }
    if ((& $has 'pip') -and ((Test-CommandAvailable 'python3') -or (Test-CommandAvailable 'python'))) {
        # On Windows 'python3' is often a Microsoft Store stub that does nothing; prefer 'python' there.
        $py = if ((Test-CommandAvailable 'python3') -and -not ($IsWindows -and (Test-CommandAvailable 'python'))) { 'python3' } else { 'python' }
        $a = @('-m', 'pip', 'install', '--user'); if ($Upgrade) { $a += '--upgrade' }; $a += $inst.pip.package
        return [pscustomobject]@{ Kind = 'pip'; Command = $py; Arguments = $a; Env = @{}; Note = 'user install; consider pipx for isolation' }
    }
    if ((& $has 'npm-local') -and (Test-CommandAvailable 'npm')) {
        $dir = Join-Path $tools $inst.'npm-local'.dir
        return [pscustomobject]@{ Kind = 'npm-local'; Command = 'npm'; Arguments = (@('install', '--prefix', $dir, '--ignore-scripts', '--no-audit', '--no-fund') + @($inst.'npm-local'.packages)); Env = @{}; Note = "installed into $dir, never into scanned repositories"; PostCopy = $inst.'npm-local'.dir }
    }
    if ((& $has 'npm') -and (Test-CommandAvailable 'npm')) {
        return [pscustomobject]@{ Kind = 'npm'; Command = 'npm'; Arguments = @('install', '-g', '--ignore-scripts', $inst.npm.package); Env = @{}; Note = '' }
    }
    if ((& $has 'cargo') -and (Test-CommandAvailable 'cargo')) {
        $a = @('install', $inst.cargo.crate, '--locked'); if ($Upgrade) { $a += '--force' }
        return [pscustomobject]@{ Kind = 'cargo'; Command = 'cargo'; Arguments = $a; Env = @{}; Note = 'compiles from source' }
    }
    if ((& $has 'go') -and (Test-CommandAvailable 'go')) {
        return [pscustomobject]@{ Kind = 'go'; Command = 'go'; Arguments = @('install', $inst.go.module); Env = @{ GOBIN = (Join-Path $tools 'bin') }; Note = 'compiles from source; modules verified by the Go checksum database' }
    }
    if ((& $has 'gem') -and (Test-CommandAvailable 'gem')) {
        return [pscustomobject]@{ Kind = 'gem'; Command = 'gem'; Arguments = @($(if ($Upgrade) { 'update' } else { 'install' }), $inst.gem.name, '--no-document', '--user-install'); Env = @{}; Note = '' }
    }
    if ((& $has 'brew') -and (Test-CommandAvailable 'brew')) {
        return [pscustomobject]@{ Kind = 'brew'; Command = 'brew'; Arguments = @($(if ($Upgrade) { 'upgrade' } else { 'install' }), $inst.brew.formula); Env = @{}; Note = '' }
    }
    if ((& $has 'winget') -and (Test-CommandAvailable 'winget')) {
        return [pscustomobject]@{ Kind = 'winget'; Command = 'winget'; Arguments = @($(if ($Upgrade) { 'upgrade' } else { 'install' }), '--id', $inst.winget.id, '-e'); Env = @{}; Note = '' }
    }
    if (& $has 'github-release') {
        return [pscustomobject]@{ Kind = 'github-release'; Command = 'gh'; Arguments = @(); Env = @{}; Repo = $inst.'github-release'.repo; Note = 'downloads a release asset and verifies SHA-256 when the release publishes checksums' }
    }
    if (& $has 'manual') { return [pscustomobject]@{ Kind = 'manual'; Command = $null; Arguments = @(); Note = "install manually: $($inst.manual.url)" } }
    $null
}

function Install-FromGitHubRelease {
    <# Downloads a release asset with gh, verifies SHA-256 from the release checksum file, extracts the executable into <toolsDir>/bin. #>
    param($Scanner, [string]$Repo)
    $bin = Join-Path (Get-ToolsDir) 'bin'
    New-Item -ItemType Directory -Force -Path $bin | Out-Null
    $os = Get-HostOs
    $osTok = switch ($os) { 'windows' { 'windows|win64|win' } 'macos' { 'darwin|macos|osx|mac' } default { 'linux' } }
    $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
    $archTok = if ($arch -eq 'arm64') { 'arm64|aarch64' } else { 'amd64|x86_64|x64|64bit|64-bit' }
    $v = Invoke-Native -File 'gh' -Arguments @('release', 'view', '--repo', $Repo, '--json', 'assets,tagName')
    if ($v.ExitCode -ne 0) { throw "gh release view failed: $($v.StdErr)" }
    $rel = $v.StdOut | ConvertFrom-Json
    $assets = @($rel.assets)
    $pick = $assets | Where-Object { $_.name -match $osTok -and $_.name -match $archTok -and $_.name -match '\.(zip|tar\.gz|tgz)$' -and $_.name -notmatch '(sbom|sig|pem|intoto)' } | Select-Object -First 1
    if (-not $pick) { throw "no release asset matched $os/$arch in $Repo $($rel.tagName); install $($Scanner.id) manually." }
    $sums = $assets | Where-Object { $_.name -match '(checksums?|sha256sums?)(\.txt)?$' -or $_.name -eq "$($pick.name).sha256" } | Select-Object -First 1
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("w3pals-install-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        $patterns = @($pick.name); if ($sums) { $patterns += $sums.name }
        foreach ($p in $patterns) {
            $d = Invoke-Native -File 'gh' -Arguments @('release', 'download', '--repo', $Repo, '--pattern', $p, '--dir', $tmp)
            if ($d.ExitCode -ne 0) { throw "download of $p failed: $($d.StdErr)" }
        }
        $file = Join-Path $tmp $pick.name
        $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($sums) {
            $text = Get-Content -LiteralPath (Join-Path $tmp $sums.name) -Raw
            if ($text -notmatch "(?im)^\s*$actual\s") { if ($text -notmatch "(?i)$actual") { throw "SHA-256 mismatch for $($pick.name): refusing to install." } }
            Write-Ok "SHA-256 verified ($actual)"
        }
        else { throw "release publishes no checksum file for $($pick.name); refusing to install an unverified binary. Install $($Scanner.id) another way." }
        $ex = Join-Path $tmp 'x'
        New-Item -ItemType Directory -Force -Path $ex | Out-Null
        if ($file -match '\.zip$') { Expand-Archive -LiteralPath $file -DestinationPath $ex -Force }
        else { $t = Invoke-Native -File 'tar' -Arguments @('-xzf', $file, '-C', $ex); if ($t.ExitCode -ne 0) { throw "tar failed: $($t.StdErr)" } }
        $exeName = $Scanner.executable
        $found = Get-ChildItem -LiteralPath $ex -Recurse -File | Where-Object { $_.Name -in @($exeName, "$exeName.exe") } | Select-Object -First 1
        if (-not $found) { throw "executable '$exeName' not found inside $($pick.name)" }
        Copy-Item -LiteralPath $found.FullName -Destination (Join-Path $bin $found.Name) -Force
        if ($os -ne 'windows') { & chmod '+x' (Join-Path $bin $found.Name) }
    }
    finally { Remove-DirectorySafe -Path $tmp }
}

function Install-AuditTools {
    <#
    .SYNOPSIS
        Installs or upgrades scanners. Shows the exact commands and asks once before running anything.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [string[]]$Id, [string[]]$Category, [switch]$All, [switch]$Upgrade, [switch]$Yes
    )
    $catalog = @(Get-AuditToolCatalog)
    $selected = @()
    if ($All) { $selected = $catalog }
    if ($Category) { $selected += @($catalog | Where-Object { $_.Category -in $Category }) }
    if ($Id) { $selected += @($catalog | Where-Object { $_.Id -in $Id }) }
    $selected = @($selected | Where-Object { -not $_.Builtin } | Sort-Object Id -Unique)
    if (-not $Upgrade) { $selected = @($selected | Where-Object { -not $_.Installed }) }
    if ($selected.Count -eq 0) { Write-Info 'Nothing to install.'; return @() }

    $reg = Get-ScannerRegistry
    $plans = foreach ($t in $selected) {
        $s = $reg | Where-Object id -eq $t.Id
        [pscustomobject]@{ Tool = $t; Scanner = $s; Plan = (Get-InstallerPlan -Scanner $s -Upgrade:$Upgrade) }
    }
    Write-Step 'Planned actions'
    foreach ($p in $plans) {
        if (-not $p.Plan) { Write-Warn "$($p.Tool.Id): no installer available on this machine (needs one of: $($p.Tool.Installers -join ', '))"; continue }
        $cmd = if ($p.Plan.Command) { "$($p.Plan.Command) $($p.Plan.Arguments -join ' ')" } else { $p.Plan.Kind }
        if ($p.Plan.Kind -eq 'github-release') { $cmd = "download release asset from $($p.Plan.Repo) and verify SHA-256" }
        Write-Info ("{0,-18} [{1}] {2}" -f $p.Tool.Id, $p.Plan.Kind, $cmd)
        if ($p.Plan.Note) { Write-Info ("{0,-18}  note: {1}" -f '', $p.Plan.Note) }
    }
    $runnable = @($plans | Where-Object { $_.Plan -and $_.Plan.Kind -notin 'manual', 'bundled', 'builtin' })
    if ($runnable.Count -eq 0) { return @() }
    if (-not $PSCmdlet.ShouldProcess("$($runnable.Count) tool(s)", 'Install')) { return @() }
    if (-not $Yes) {
        if (-not (Read-YesNo -Prompt "Run these $($runnable.Count) installation(s) now?" -Default $false)) { Write-Warn 'Cancelled. Nothing was installed.'; return @() }
    }
    $results = foreach ($p in $runnable) {
        $ok = $false; $msg = ''
        try {
            if ($p.Plan.Kind -eq 'github-release') { Install-FromGitHubRelease -Scanner $p.Scanner -Repo $p.Plan.Repo; $ok = $true }
            else {
                $sw = [System.Diagnostics.Stopwatch]::StartNew()
                $envMap = @{}; if ($p.Plan.Env) { $envMap = $p.Plan.Env }
                if ($p.Plan.Kind -eq 'go') { New-Item -ItemType Directory -Force -Path (Join-Path (Get-ToolsDir) 'bin') | Out-Null }
                $r = Invoke-ScannerProcess -FilePath (Get-Command $p.Plan.Command -CommandType Application | Select-Object -First 1).Source -Arguments $p.Plan.Arguments -Environment $envMap -TimeoutSeconds 1800
                $ok = ($r.ExitCode -eq 0 -and -not $r.TimedOut)
                if (-not $ok) { $msg = Protect-Text $r.StdErr 300 }
                $postCopyProperty = $p.Plan.PSObject.Properties['PostCopy']
                if ($ok -and $null -ne $postCopyProperty -and $postCopyProperty.Value) {
                    $dst = Join-Path (Get-ToolsDir) $postCopyProperty.Value
                    $sourceConfig = Join-Path (Get-W3palsRoot) 'config/rules/eslint/eslint.config.cjs'
                    if (-not (Test-Path -LiteralPath $sourceConfig -PathType Leaf)) { throw "Required ESLint configuration file not found: $sourceConfig" }
                    Copy-Item -LiteralPath $sourceConfig -Destination $dst -Force
                }
                if ($ok -and $p.Tool.Id -eq 'bundler-audit') { [void](Invoke-ScannerProcess -FilePath (Resolve-ToolExecutable -Scanner $p.Scanner) -Arguments @('update') -TimeoutSeconds 300) }
            }
        }
        catch { $msg = $_.Exception.Message }
        if ($ok) { Write-Ok "$($p.Tool.Id): installed" } else { Write-Fail "$($p.Tool.Id): $msg" }
        [pscustomobject]@{ Id = $p.Tool.Id; Success = $ok; Message = $msg }
    }
    @($results)
}
