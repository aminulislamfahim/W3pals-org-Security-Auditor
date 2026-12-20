# Audit.NodeJs.ps1 - Node.js hygiene checks from committed manifests (no install, no code execution).
# Requires Common.ps1, Extract.ps1.
#
# Check IDs
#   NODE-EOL-PIN         pinned Node major is past end-of-life
#   NODE-EOL-SOON        pinned Node major reaches end-of-life within 180 days
#   NODE-EOL-RANGE       version range / floor still allows an EOL major
#   NODE-FLOATING        floating spec (latest, lts/*, node) - not reproducible
#   NODE-INCONSISTENT    different Node majors declared in different places
#   NODE-NO-ENGINES      project declares no Node version anywhere
#   NODE-NO-LOCKFILE     project has no lockfile
#   NODE-MULTI-LOCKFILE  more than one package-manager lockfile in a folder
#   NODE-DEP-SOURCE      dependency from git/http/GitHub shorthand, or unpinned (*, latest)
#   NODE-LIFECYCLE       preinstall/install/postinstall scripts present
#   NODE-ENV-COMMITTED   .env style file committed to the default branch
#   NODE-BAD-JSON        package.json could not be parsed

# Embedded fallback used only when endoflife.date is unreachable. Verify against https://nodejs.org/en/about/previous-releases
$script:NodeEolFallback = @{
    10 = '2021-04-30'; 12 = '2022-04-30'; 14 = '2023-04-30'; 16 = '2023-09-11'; 18 = '2025-04-30'
    19 = '2023-06-01'; 20 = '2026-04-30'; 21 = '2024-06-01'; 22 = '2027-04-30'; 23 = '2025-06-01'
    24 = '2028-04-30'; 25 = '2026-06-01'
}
$script:NodeCodenames = @{
    argon = 4; boron = 6; carbon = 8; dubnium = 10; erbium = 12; fermium = 14; gallium = 16
    hydrogen = 18; iron = 20; jod = 22; krypton = 24
}
$script:NodeReleaseInfo = $null

function Get-NodeReleaseInfo {
    <# major -> @{ Eol = [datetime]/$null }; cached per run. Source noted in .Source #>
    if ($script:NodeReleaseInfo) { return $script:NodeReleaseInfo }
    $table = @{}
    $source = 'embedded-fallback'
    try {
        $data = Invoke-RestMethod -Uri 'https://endoflife.date/api/nodejs.json' -TimeoutSec 15 -ErrorAction Stop
        foreach ($d in $data) {
            $major = [int]("$($d.cycle)".Split('.')[0])
            $eol = $null
            if ($d.eol -is [datetime]) { $eol = $d.eol }
            elseif ($d.eol -is [string]) { $eol = [datetime]::Parse($d.eol, [System.Globalization.CultureInfo]::InvariantCulture) }
            $table[$major] = [pscustomobject]@{ Major = $major; Eol = $eol }
        }
        if ($table.Count -gt 0) { $source = 'endoflife.date' }
    }
    catch { $table = @{} }
    if ($table.Count -eq 0) {
        foreach ($k in $script:NodeEolFallback.Keys) {
            $table[$k] = [pscustomobject]@{ Major = $k; Eol = [datetime]::Parse($script:NodeEolFallback[$k], [System.Globalization.CultureInfo]::InvariantCulture) }
        }
    }
    $script:NodeReleaseInfo = [pscustomobject]@{ Table = $table; Source = $source; MaxKnown = ($table.Keys | Measure-Object -Maximum).Maximum }
    $script:NodeReleaseInfo
}

function Get-NodeMajorStatus {
    <# supported | eol-soon | eol | unknown #>
    param([int]$Major)
    $info = Get-NodeReleaseInfo
    $row = $info.Table[$Major]
    if (-not $row -or -not $row.Eol) {
        if ($Major -lt 10) { return 'eol' }
        return 'unknown'
    }
    $now = Get-Date
    if ($row.Eol -le $now) { return 'eol' }
    if ($row.Eol -le $now.AddDays(180)) { return 'eol-soon' }
    'supported'
}

function ConvertFrom-NodeSpec {
    <#
    Turns a Node version spec into @{ Floating; Majors[]; Kind } where Kind is 'pin' or 'floor'.
    Examples: '20' pin, '^20.11.0' pin, '>=18' floor, '18 || 20' pin(18,20), 'lts/iron' pin(20), 'latest' floating.
    #>
    param([string]$Spec)
    $s = "$Spec".Trim().Trim('"', "'").ToLowerInvariant()
    if (-not $s) { return $null }
    if ($s -match '^lts/([a-z]+)$' -and $script:NodeCodenames.ContainsKey($Matches[1])) {
        return [pscustomobject]@{ Floating = $false; Majors = @($script:NodeCodenames[$Matches[1]]); Kind = 'pin' }
    }
    if ($s -in 'latest', 'node', 'stable', 'current', 'lts/*', '*', 'lts', 'x') {
        return [pscustomobject]@{ Floating = $true; Majors = @(); Kind = 'pin' }
    }
    $majors = [System.Collections.Generic.List[int]]::new()
    $kind = 'pin'
    foreach ($seg in ($s -split '\|\|')) {
        $m = [regex]::Match($seg.Trim(), '^(?<op>>=|>|<=|<|\^|~|=|v)?\s*v?(?<maj>\d+)')
        if (-not $m.Success) { continue }
        $majors.Add([int]$m.Groups['maj'].Value)
        $op = $m.Groups['op'].Value
        if ($op -eq '>=' -or $op -eq '>') { $kind = 'floor' }
    }
    if ($majors.Count -eq 0) { return $null }
    [pscustomobject]@{ Floating = $false; Majors = @($majors | Sort-Object -Unique); Kind = $kind }
}

function New-ConfigFinding {
    <# Shared record shape for nodejs and nextjs findings. #>
    param($Ctx, [string]$Audit, [string]$SubPath, [string]$CheckId, [string]$Severity, [string]$Title, [string]$Detail, [string]$File, [string]$Recommendation)
    [pscustomobject][ordered]@{
        Repository     = $Ctx.Repo.FullName
        Branch         = $Ctx.Branch
        Archived       = $Ctx.Repo.Archived
        Audit          = $Audit
        SubPath        = if ($SubPath) { $SubPath } else { '.' }
        CheckId        = $CheckId
        Severity       = $Severity
        Title          = $Title
        Detail         = $Detail
        File           = $File
        Recommendation = $Recommendation
    }
}

function Get-DeclaredNodeSpecs {
    <# Every place a Node version is declared for a project folder (and CI/Docker files repo-wide). #>
    param($Ctx)
    $specs = [System.Collections.Generic.List[object]]::new()

    foreach ($rel in $Ctx.Pkg.Keys) {
        $pkg = $Ctx.Pkg[$rel]
        if (-not $pkg) { continue }
        if ($pkg.engines.node) { $specs.Add([pscustomobject]@{ File = $rel; Spec = "$($pkg.engines.node)"; Origin = 'engines.node' }) }
        if ($pkg.volta.node) { $specs.Add([pscustomobject]@{ File = $rel; Spec = "$($pkg.volta.node)"; Origin = 'volta.node' }) }
    }
    foreach ($rel in @($Ctx.Extracted | Where-Object { $_ -match '(^|/)(\.nvmrc|\.node-version)$' })) {
        $first = ((Read-ExtractedText -Ctx $Ctx -Rel $rel) -split "`n" | Where-Object { $_.Trim() -and $_.Trim() -notmatch '^#' } | Select-Object -First 1)
        if ($first) { $specs.Add([pscustomobject]@{ File = $rel; Spec = $first.Trim(); Origin = ($rel -replace '^.*/', '') }) }
    }
    foreach ($rel in @($Ctx.Extracted | Where-Object { $_ -match '(^|/)\.tool-versions$' })) {
        foreach ($line in ((Read-ExtractedText -Ctx $Ctx -Rel $rel) -split "`n")) {
            if ($line -match '^\s*(nodejs|node)\s+(\S+)') { $specs.Add([pscustomobject]@{ File = $rel; Spec = $Matches[2]; Origin = '.tool-versions' }) }
        }
    }
    foreach ($rel in @($Ctx.Extracted | Where-Object { $_ -match '(^|/)Dockerfile[^/]*$' })) {
        foreach ($m in [regex]::Matches((Read-ExtractedText -Ctx $Ctx -Rel $rel), '(?im)^\s*FROM\s+(?:--platform=\S+\s+)?(?:docker\.io/library/)?node:(\d+)')) {
            $specs.Add([pscustomobject]@{ File = $rel; Spec = $m.Groups[1].Value; Origin = 'Dockerfile FROM' })
        }
    }
    foreach ($rel in @($Ctx.Extracted | Where-Object { $_ -match '^\.github/workflows/' })) {
        foreach ($m in [regex]::Matches((Read-ExtractedText -Ctx $Ctx -Rel $rel), '(?im)^\s*node-version:\s*\[?([^\]\r\n#]+)')) {
            foreach ($v in ($m.Groups[1].Value -split ',')) {
                $clean = $v.Trim().Trim('"', "'")
                if ($clean -and $clean -notmatch '\$\{\{') { $specs.Add([pscustomobject]@{ File = $rel; Spec = $clean; Origin = 'workflow node-version' }) }
            }
        }
    }
    $specs.ToArray()
}

function Invoke-NodeJsAudit {
    <# Returns: @{ Status = ok|na; Records; Note } #>
    param($Ctx)
    $findings = [System.Collections.Generic.List[object]]::new()
    $add = { param($f) $findings.Add($f) }

    $envFiles = @(Get-EnvFilesCommitted -Ctx $Ctx)
    if ($envFiles.Count -eq 0 -and $Ctx.Pkg.Count -eq 0 -and @(Get-DeclaredNodeSpecs -Ctx $Ctx).Count -eq 0) {
        return [pscustomobject]@{ Status = 'na'; Records = @(); Note = 'No package.json, Node version declarations or .env files found.' }
    }

    $release = Get-NodeReleaseInfo
    $note = "EOL data: $($release.Source)"

    # --- Node runtime declarations ----------------------------------------------
    $specs = @(Get-DeclaredNodeSpecs -Ctx $Ctx)
    $declaredMajors = [System.Collections.Generic.HashSet[int]]::new()
    foreach ($s in $specs) {
        $parsed = ConvertFrom-NodeSpec -Spec $s.Spec
        if (-not $parsed) { continue }
        if ($parsed.Floating) {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nodejs' -SubPath (Get-RelativeDir $s.File) -CheckId 'NODE-FLOATING' -Severity 'low' `
                    -Title 'Floating Node.js version' -Detail "$($s.Origin) = '$($s.Spec)'" -File $s.File `
                    -Recommendation 'Pin a specific supported LTS major so builds are reproducible.')
            continue
        }
        foreach ($m in $parsed.Majors) { [void]$declaredMajors.Add($m) }
        $lowest = ($parsed.Majors | Measure-Object -Minimum).Minimum
        $eolMajors = @($parsed.Majors | Where-Object { (Get-NodeMajorStatus -Major $_) -eq 'eol' })
        $soonMajors = @($parsed.Majors | Where-Object { (Get-NodeMajorStatus -Major $_) -eq 'eol-soon' })

        if ($parsed.Kind -eq 'pin' -and $eolMajors.Count -gt 0) {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nodejs' -SubPath (Get-RelativeDir $s.File) -CheckId 'NODE-EOL-PIN' -Severity 'high' `
                    -Title "Node.js $($eolMajors -join ', ') is end-of-life" -Detail "$($s.Origin) = '$($s.Spec)'" -File $s.File `
                    -Recommendation 'Upgrade to an active or maintenance LTS release; EOL versions receive no security fixes.')
        }
        elseif ($parsed.Kind -eq 'floor' -and (Get-NodeMajorStatus -Major $lowest) -eq 'eol') {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nodejs' -SubPath (Get-RelativeDir $s.File) -CheckId 'NODE-EOL-RANGE' -Severity 'low' `
                    -Title "Version range allows end-of-life Node.js $lowest" -Detail "$($s.Origin) = '$($s.Spec)'" -File $s.File `
                    -Recommendation 'Raise the minimum to a supported LTS major.')
        }
        elseif ($eolMajors.Count -gt 0) {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nodejs' -SubPath (Get-RelativeDir $s.File) -CheckId 'NODE-EOL-RANGE' -Severity 'low' `
                    -Title "Version list includes end-of-life Node.js $($eolMajors -join ', ')" -Detail "$($s.Origin) = '$($s.Spec)'" -File $s.File `
                    -Recommendation 'Drop EOL versions from the matrix or range.')
        }
        elseif ($soonMajors.Count -gt 0) {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nodejs' -SubPath (Get-RelativeDir $s.File) -CheckId 'NODE-EOL-SOON' -Severity 'medium' `
                    -Title "Node.js $($soonMajors -join ', ') reaches end-of-life within 180 days" -Detail "$($s.Origin) = '$($s.Spec)'" -File $s.File `
                    -Recommendation 'Plan the upgrade to the next LTS now.')
        }
    }
    if ($declaredMajors.Count -gt 1) {
        $list = ($declaredMajors | Sort-Object) -join ', '
        & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nodejs' -SubPath '' -CheckId 'NODE-INCONSISTENT' -Severity 'low' `
                -Title 'Different Node.js majors declared in different places' -Detail "Majors seen: $list" -File '' `
                -Recommendation 'Align engines, .nvmrc, Dockerfile and CI to one major (CI matrices may intentionally differ).')
    }

    # --- Per-project checks -----------------------------------------------------
    foreach ($root in (Get-ProjectRoots -Ctx $Ctx)) {
        $pkg = $Ctx.Pkg[$root.PackageJson]
        $dirLabel = $root.Dir

        if (-not $pkg) {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nodejs' -SubPath $dirLabel -CheckId 'NODE-BAD-JSON' -Severity 'info' `
                    -Title 'package.json could not be parsed' -Detail '' -File $root.PackageJson -Recommendation 'Fix the JSON syntax.')
            continue
        }

        $hasDeclaration = @($specs | Where-Object {
                $d = Get-RelativeDir $_.File
                ($_.Origin -eq 'workflow node-version') -or (Test-DirCovers -Parent $dirLabel -Child $d) -or (Test-DirCovers -Parent $d -Child $dirLabel)
            }).Count -gt 0
        if (-not $hasDeclaration) {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nodejs' -SubPath $dirLabel -CheckId 'NODE-NO-ENGINES' -Severity 'low' `
                    -Title 'No Node.js version declared' -Detail 'No engines.node, .nvmrc, .node-version, Dockerfile or CI version found.' -File $root.PackageJson `
                    -Recommendation 'Add "engines": { "node": ">=22" } (or your LTS) and an .nvmrc.')
        }

        if (-not (Test-HasAnyLockfileCovering -Ctx $Ctx -Dir $dirLabel)) {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nodejs' -SubPath $dirLabel -CheckId 'NODE-NO-LOCKFILE' -Severity 'medium' `
                    -Title 'No lockfile committed' -Detail 'Installs are not reproducible and audit results reflect today''s resolution.' -File $root.PackageJson `
                    -Recommendation 'Commit pnpm-lock.yaml (or your package manager''s lockfile).')
        }
        $locks = @(Get-LockfilesInDir -Ctx $Ctx -Dir $dirLabel)
        if ($locks.Count -gt 1) {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nodejs' -SubPath $dirLabel -CheckId 'NODE-MULTI-LOCKFILE' -Severity 'low' `
                    -Title 'Multiple lockfiles in one folder' -Detail ($locks -join ', ') -File $root.PackageJson `
                    -Recommendation 'Keep a single lockfile for the package manager you actually use.')
        }
    }

    # --- Per-package.json checks (every package, not just roots) ----------------
    foreach ($rel in $Ctx.Pkg.Keys) {
        $pkg = $Ctx.Pkg[$rel]
        if (-not $pkg) { continue }
        $dir = Get-RelativeDir $rel

        $bad = [System.Collections.Generic.List[string]]::new()
        foreach ($section in 'dependencies', 'devDependencies', 'optionalDependencies') {
            if (-not $pkg.$section) { continue }
            foreach ($d in $pkg.$section.PSObject.Properties) {
                $v = "$($d.Value)".Trim()
                if ($v -match '^(git(\+[a-z]+)?:|git@|https?:|github:|gitlab:|bitbucket:)' -or
                    $v -match '^[\w.-]+/[\w.-]+(#.*)?$' -or
                    $v -in '*', 'latest', 'x', '') {
                    $bad.Add("$($d.Name)@$v ($section)")
                }
            }
        }
        if ($bad.Count -gt 0) {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nodejs' -SubPath $dir -CheckId 'NODE-DEP-SOURCE' -Severity 'medium' `
                    -Title 'Dependencies from non-registry sources or unpinned' -Detail (Join-Limited -Values $bad -Separator '; ' -Max 10) -File $rel `
                    -Recommendation 'Use registry versions with a lockfile, or pin git dependencies to a full commit SHA.')
        }

        $hooks = @(@('preinstall', 'install', 'postinstall') | Where-Object { $pkg.scripts.$_ })
        if ($hooks.Count -gt 0) {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nodejs' -SubPath $dir -CheckId 'NODE-LIFECYCLE' -Severity 'info' `
                    -Title 'Install lifecycle scripts present' -Detail ($hooks -join ', ') -File $rel `
                    -Recommendation 'Review what these run; they execute during installs (supply-chain surface).')
        }
    }

    # --- Committed .env files ---------------------------------------------------
    if ($envFiles.Count -gt 0) {
        & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nodejs' -SubPath '' -CheckId 'NODE-ENV-COMMITTED' -Severity 'high' `
                -Title 'Environment file committed to the default branch' -Detail (Join-Limited -Values $envFiles -Separator '; ' -Max 10) -File ($envFiles | Select-Object -First 1) `
                -Recommendation 'Remove from git, rotate any credentials it contains, and add it to .gitignore. Use .env.example for templates.')
    }

    [pscustomobject]@{ Status = 'ok'; Records = @($findings); Note = $note }
}
