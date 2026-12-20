# Audit.NextJs.ps1 - Next.js specific checks: version, advisories, next.config hardening, middleware review.
# Requires Common.ps1, Extract.ps1, Audit.NodeJs.ps1 (New-ConfigFinding), Audit.Pnpm.ps1.
#
# Check IDs
#   NEXT-ADVISORY            known advisory affecting next / @next/* / eslint-config-next (from pnpm audit)
#   NEXT-OUTDATED-MAJOR      installed major is behind the latest published major
#   NEXT-SOURCEMAPS          productionBrowserSourceMaps enabled
#   NEXT-POWERED-BY          X-Powered-By header not disabled
#   NEXT-HEADERS-MISSING     recommended security headers not found in config/middleware/vercel.json
#   NEXT-SVG                 dangerouslyAllowSVG enabled
#   NEXT-IMAGES-WILDCARD     image optimizer allows any remote host
#   NEXT-BUILD-CHECKS-OFF    ESLint or TypeScript errors ignored during build
#   NEXT-ENV-INLINED         secret-looking keys in next.config `env` (inlined into client bundle)
#   NEXT-SERVERACTIONS-ORIGINS  Server Actions allowedOrigins contains a wildcard
#   NEXT-MIDDLEWARE-AUTH     authorization logic lives in middleware (review)
#
# Config checks are static pattern matches on committed files: fast and dependency-free, but heuristic.
# Headers may legitimately be set by a CDN or reverse proxy; findings say so.

$script:NextLatestMajor = $null
$script:NextLatestFetched = $false

function Get-NextLatestMajor {
    if ($script:NextLatestFetched) { return $script:NextLatestMajor }
    $script:NextLatestFetched = $true
    try {
        $r = Invoke-RestMethod -Uri 'https://registry.npmjs.org/next/latest' -TimeoutSec 15 -ErrorAction Stop
        $script:NextLatestMajor = [int]("$($r.version)".Split('.')[0])
    }
    catch { $script:NextLatestMajor = $null }
    $script:NextLatestMajor
}

function Get-ResolvedPackageVersions {
    <# Best-effort resolved versions of a package from the lockfile(s) covering a project folder. #>
    param($Ctx, [string]$Dir, [string]$Package)
    $found = [System.Collections.Generic.HashSet[string]]::new()
    $esc = [regex]::Escape($Package)
    $locks = @($Ctx.Extracted | Where-Object { $_ -match '(^|/)(pnpm-lock\.yaml|package-lock\.json|npm-shrinkwrap\.json|yarn\.lock)$' } |
            Where-Object { Test-DirCovers -Parent (Get-RelativeDir $_) -Child $Dir })
    foreach ($rel in $locks) {
        $text = Read-ExtractedText -Ctx $Ctx -Rel $rel
        if ($rel -match 'pnpm-lock\.yaml$') {
            foreach ($m in [regex]::Matches($text, "(?m)^\s+$esc`:\s*\r?\n\s+specifier:[^\r\n]*\r?\n\s+version:\s*['""]?([0-9]+\.[0-9]+\.[0-9]+[^\s'""(]*)")) {
                [void]$found.Add($m.Groups[1].Value)
            }
            if ($text -match "(?m)^lockfileVersion:\s*'?5") {
                foreach ($m in [regex]::Matches($text, "(?m)^\s+$esc`:\s+['""]?([0-9]+\.[0-9]+\.[0-9]+[^\s'""(]*)")) { [void]$found.Add($m.Groups[1].Value) }
            }
        }
        elseif ($rel -match '(package-lock|npm-shrinkwrap)\.json$') {
            try {
                $j = $text | ConvertFrom-Json -ErrorAction Stop
                $v = $j.packages."node_modules/$Package".version
                if (-not $v) { $v = $j.dependencies.$Package.version }
                if ($v) { [void]$found.Add("$v") }
            }
            catch { }
        }
        elseif ($rel -match 'yarn\.lock$') {
            foreach ($m in [regex]::Matches($text, "(?m)^[`"']?$esc@[^\r\n]*:\r?\n\s+version\s+[`"']?([^`"'\r\n]+)")) { [void]$found.Add($m.Groups[1].Value.Trim()) }
        }
    }
    @($found | Sort-Object)
}

function Remove-JsComments {
    param([string]$Text)
    $t = [regex]::Replace($Text, '/\*.*?\*/', '', [System.Text.RegularExpressions.RegexOptions]::Singleline)
    [regex]::Replace($t, '(?m)^\s*//.*$', '')
}

function Invoke-NextJsAudit {
    <# Returns: @{ Status = ok|na; Records; Note; Version } #>
    param($Ctx)

    $nextProjects = @($Ctx.Pkg.Keys | Where-Object {
            $p = $Ctx.Pkg[$_]
            $p -and ($p.dependencies.next -or $p.devDependencies.next -or $p.peerDependencies.next)
        })
    if ($nextProjects.Count -eq 0) {
        return [pscustomobject]@{ Status = 'na'; Records = @(); Note = 'next is not a dependency in any package.json.'; Version = '' }
    }

    $findings = [System.Collections.Generic.List[object]]::new()
    $add = { param($f) $findings.Add($f) }
    $allVersions = [System.Collections.Generic.List[string]]::new()
    $notes = [System.Collections.Generic.List[string]]::new()

    # Advisories come from the same data source as the pnpm audit (memoised, so no second registry call).
    $advisories = @()
    if ($Ctx.Options.PnpmAvailable) {
        $pn = Invoke-PnpmAudit -Ctx $Ctx
        $advisories = @($pn.Records | Where-Object { $_.Package -match '^(next|@next/.+|eslint-config-next)$' })
        if ($pn.Status -in 'error', 'partial') { $notes.Add("pnpm audit $($pn.Status): advisory list may be incomplete.") }
    }
    else { $notes.Add('pnpm not installed: Next.js advisories skipped (static checks only).') }

    $latestMajor = Get-NextLatestMajor

    foreach ($pkgRel in $nextProjects) {
        $dir = Get-RelativeDir $pkgRel
        $pkg = $Ctx.Pkg[$pkgRel]
        $spec = "$($pkg.dependencies.next)$($pkg.devDependencies.next)$($pkg.peerDependencies.next)"
        $resolved = @(Get-ResolvedPackageVersions -Ctx $Ctx -Dir $dir -Package 'next')
        $shown = if ($resolved.Count) { $resolved -join ', ' } else { $spec }
        $allVersions.Add($shown)

        # --- version currency ---------------------------------------------------
        $verText = if ($resolved.Count) { $resolved[-1] } else { $spec }
        $mv = [regex]::Match($verText, '(\d+)')
        if ($mv.Success -and $latestMajor) {
            $behind = $latestMajor - [int]$mv.Groups[1].Value
            if ($behind -ge 2) {
                & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nextjs' -SubPath $dir -CheckId 'NEXT-OUTDATED-MAJOR' -Severity 'medium' `
                        -Title "Next.js $verText is $behind major versions behind latest ($latestMajor)" -Detail "Declared '$spec', resolved '$shown'" -File $pkgRel `
                        -Recommendation 'Older majors stop receiving security fixes; plan an upgrade.')
            }
            elseif ($behind -eq 1) {
                & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nextjs' -SubPath $dir -CheckId 'NEXT-OUTDATED-MAJOR' -Severity 'low' `
                        -Title "Next.js $verText is one major version behind latest ($latestMajor)" -Detail "Declared '$spec', resolved '$shown'" -File $pkgRel `
                        -Recommendation 'Check the support policy for your major and schedule the upgrade.')
            }
        }

        # --- advisories ---------------------------------------------------------
        foreach ($a in @($advisories | Where-Object { $_.SubPath -eq $(if ($dir) { $dir } else { '.' }) -or $_.SubPath -eq '.' -or $dir -eq '' })) {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nextjs' -SubPath $dir -CheckId 'NEXT-ADVISORY' -Severity (ConvertTo-FindingSeverity $a.Severity) `
                    -Title "$($a.Title) [$($a.GHSA)]" -Detail "Package $($a.Package) installed $($a.InstalledVersions); vulnerable $($a.VulnerableVersions); patched $($a.PatchedVersions)" -File $a.LockSource `
                    -Recommendation "Upgrade to a patched version ($($a.PatchedVersions)). $($a.AdvisoryURL)")
        }

        # --- next.config hardening ---------------------------------------------
        $prefix = if ($dir) { "$dir/" } else { '' }
        $escPrefix = [regex]::Escape($prefix)
        $cfgRel = @($Ctx.Extracted | Where-Object { $_ -match "^${escPrefix}next\.config\.(js|mjs|cjs|ts)$" }) | Select-Object -First 1
        $mwRels = @($Ctx.Extracted | Where-Object { $_ -match "^${escPrefix}(src/)?middleware\.(js|ts)$" })
        $vercelRel = @($Ctx.Extracted | Where-Object { $_ -eq "${prefix}vercel.json" })

        $cfg = ''
        if ($cfgRel) { $cfg = Remove-JsComments (Read-ExtractedText -Ctx $Ctx -Rel $cfgRel) }
        $mw = ($mwRels | ForEach-Object { Remove-JsComments (Read-ExtractedText -Ctx $Ctx -Rel $_) }) -join "`n"
        $vercel = ($vercelRel | ForEach-Object { Read-ExtractedText -Ctx $Ctx -Rel $_ }) -join "`n"
        $cfgFile = if ($cfgRel) { $cfgRel } else { $pkgRel }

        if (-not $cfgRel) { $notes.Add("No next.config.* in '$(if ($dir) { $dir } else { '.' })' (defaults apply).") }

        if ($cfg -match 'productionBrowserSourceMaps\s*:\s*true') {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nextjs' -SubPath $dir -CheckId 'NEXT-SOURCEMAPS' -Severity 'medium' `
                    -Title 'Production browser source maps are public' -Detail 'productionBrowserSourceMaps: true' -File $cfgFile `
                    -Recommendation 'Disable, or upload source maps to your error tracker instead of serving them.')
        }
        if ($cfgRel -and $cfg -notmatch 'poweredByHeader\s*:\s*false') {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nextjs' -SubPath $dir -CheckId 'NEXT-POWERED-BY' -Severity 'low' `
                    -Title 'X-Powered-By header is not disabled' -Detail 'poweredByHeader is not set to false' -File $cfgFile `
                    -Recommendation 'Set poweredByHeader: false to avoid advertising the framework.')
        }

        $headerCorpus = "$cfg`n$mw`n$vercel"
        $expected = [ordered]@{
            'Content-Security-Policy'   = 'Content-Security-Policy'
            'Strict-Transport-Security' = 'Strict-Transport-Security'
            'X-Content-Type-Options'    = 'X-Content-Type-Options'
            'Clickjacking protection'   = 'X-Frame-Options|frame-ancestors'
            'Referrer-Policy'           = 'Referrer-Policy'
        }
        $missing = @($expected.Keys | Where-Object { $headerCorpus -notmatch $expected[$_] })
        if ($missing.Count -gt 0) {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nextjs' -SubPath $dir -CheckId 'NEXT-HEADERS-MISSING' -Severity 'low' `
                    -Title 'Recommended security headers not found in config' -Detail ("Missing: " + ($missing -join ', ') + '. They may be set by a CDN or reverse proxy; verify with a live response.') -File $cfgFile `
                    -Recommendation 'Add them through headers() in next.config, middleware, or your edge/proxy.')
        }

        if ($cfg -match 'dangerouslyAllowSVG\s*:\s*true') {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nextjs' -SubPath $dir -CheckId 'NEXT-SVG' -Severity 'medium' `
                    -Title 'Image optimizer serves untrusted SVG' -Detail 'images.dangerouslyAllowSVG: true' -File $cfgFile `
                    -Recommendation 'Keep it off, or pair with a strict contentSecurityPolicy and contentDispositionType: attachment.')
        }
        if ($cfg -match 'hostname\s*:\s*[''"]\*\*?[''"]' -or $cfg -match 'domains\s*:\s*\[[^\]]*[''"]\*[''"]') {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nextjs' -SubPath $dir -CheckId 'NEXT-IMAGES-WILDCARD' -Severity 'medium' `
                    -Title 'Image optimizer accepts any remote host' -Detail 'images.remotePatterns/domains contains a wildcard' -File $cfgFile `
                    -Recommendation 'List only the hosts you load images from; wildcards enable abuse of your optimizer.')
        }
        if ($cfg -match 'ignoreDuringBuilds\s*:\s*true' -or $cfg -match 'ignoreBuildErrors\s*:\s*true') {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nextjs' -SubPath $dir -CheckId 'NEXT-BUILD-CHECKS-OFF' -Severity 'low' `
                    -Title 'Lint or type errors are ignored during build' -Detail 'eslint.ignoreDuringBuilds / typescript.ignoreBuildErrors is true' -File $cfgFile `
                    -Recommendation 'Fail the build on errors, or run the checks in CI.')
        }
        $envBlock = [regex]::Match($cfg, '(?s)\benv\s*:\s*\{(?<body>[^}]*)\}')
        if ($envBlock.Success) {
            $names = @([regex]::Matches($envBlock.Groups['body'].Value, '(?i)[''"]?([A-Z0-9_]*(secret|token|password|passwd|private|api_?key|credential)[A-Z0-9_]*)[''"]?\s*:') | ForEach-Object { $_.Groups[1].Value })
            if ($names.Count -gt 0) {
                & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nextjs' -SubPath $dir -CheckId 'NEXT-ENV-INLINED' -Severity 'high' `
                        -Title 'Secret-looking keys inlined by next.config env' -Detail ($names -join ', ') -File $cfgFile `
                        -Recommendation 'Values in next.config env are baked into the client bundle. Read secrets at runtime on the server only.')
            }
        }
        if ($cfg -match 'allowedOrigins\s*:\s*\[[^\]]*[''"]\*[''"]') {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nextjs' -SubPath $dir -CheckId 'NEXT-SERVERACTIONS-ORIGINS' -Severity 'medium' `
                    -Title 'Server Actions allow any origin' -Detail 'serverActions.allowedOrigins contains a wildcard' -File $cfgFile `
                    -Recommendation 'List the exact origins that may call Server Actions.')
        }
        if ($mw -and $mw -match '(?i)(auth|session|token|jwt|cookie)' -and $mw -match 'NextResponse\.(redirect|rewrite)|new\s+Response') {
            & $add (New-ConfigFinding -Ctx $Ctx -Audit 'nextjs' -SubPath $dir -CheckId 'NEXT-MIDDLEWARE-AUTH' -Severity 'info' `
                    -Title 'Authorization logic appears to live in middleware' -Detail ($mwRels -join ', ') -File ($mwRels | Select-Object -First 1) `
                    -Recommendation 'Also enforce authorization in route handlers, server actions and data access. Middleware-only checks have been bypassed before (e.g. CVE-2025-29927).')
        }
    }

    [pscustomobject]@{
        Status  = 'ok'
        Records = @($findings)
        Note    = (@($notes | Select-Object -Unique) -join ' ')
        Version = (@($allVersions | Select-Object -Unique) -join '; ')
    }
}
