# Native-output parsers for dependency scanners. Each returns an array of raw-finding hashtables.
# Status of each parser is recorded in config/scanner-registry.json (integrationStatus).
if ($null -eq (Get-Variable -Name ParserMap -Scope Script -ErrorAction Ignore)) { $script:ParserMap = @{} }

function ConvertFrom-NpmAuditOutput {
    # Captured real npm audit v2 output; the v1 'advisories' shape (older npm/pnpm) is handled from documentation.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    if ($j.PSObject.Properties['error'] -and $j.error) { throw "audit tool reported an error: $(Protect-Text (Get-SafeProp $j 'error' 'summary') 200)" }
    if ($j.PSObject.Properties['vulnerabilities'] -and $j.vulnerabilities) {
        foreach ($v in $j.vulnerabilities.PSObject.Properties.Value) {
            $fixed = $null
            $fa = $v.fixAvailable
            if ($fa -is [psobject] -and $fa.PSObject.Properties['version']) { $fixed = $fa.version }
            foreach ($via in @($v.via)) {
                if ($via -isnot [psobject] -or -not $via.PSObject.Properties['title']) { continue }
                $cwe = @($via.cwe) | Select-Object -First 1
                $score = Get-SafeProp $via 'cvss' 'score'
                $out.Add(@{
                        Title = $via.title; Description = "Affected range: $($via.range). Direct dependency: $($v.isDirect). Dependency path starts at $($Context.Target)."
                        Severity = $via.severity; Package = $via.name; Fixed = $fixed
                        CWE = $cwe; NativeId = "$($via.source)"; References = @($via.url)
                        Remediation = if ($fixed) { "Upgrade $($v.name) to $fixed (or the latest compatible version)." } else { 'No automatic fix reported; review the advisory.' }
                        File = $Context.TargetFile; CVE = $null; Confidence = 'high'; Score = $score
                    })
            }
        }
    }
    elseif ($j.PSObject.Properties['advisories'] -and $j.advisories) {
        foreach ($a in $j.advisories.PSObject.Properties.Value) {
            $ver = @($a.findings | ForEach-Object { $_.version }) | Select-Object -First 1
            $out.Add(@{
                    Title = $a.title; Description = $a.overview; Severity = $a.severity; Package = $a.module_name; Installed = $ver
                    Fixed = $a.patched_versions; CWE = ("$($a.cwe)" -split ',' | Select-Object -First 1); CVE = (Select-CveId $a.cves)
                    NativeId = "$($a.id)"; References = @($a.url); Remediation = $a.recommendation; File = $Context.TargetFile; Confidence = 'high'
                })
        }
    }
    $out.ToArray()
}
$script:ParserMap['npm-audit'] = 'ConvertFrom-NpmAuditOutput'

function ConvertFrom-YarnAuditOutput {
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($line in ($Text -split "`n")) {
        if (-not $line.Trim().StartsWith('{')) { continue }
        try { $o = $line | ConvertFrom-Json -ErrorAction Stop } catch { continue }
        if ($o.type -ne 'auditAdvisory') { continue }
        $a = $o.data.advisory
        $out.Add(@{
                Title = $a.title; Description = $a.overview; Severity = $a.severity; Package = $a.module_name
                Installed = (@($a.findings | ForEach-Object { $_.version }) | Select-Object -First 1)
                Fixed = $a.patched_versions; CWE = ("$($a.cwe)" -split ',' | Select-Object -First 1); CVE = (Select-CveId $a.cves)
                NativeId = "$($a.id)"; References = @($a.url); Remediation = $a.recommendation; File = $Context.TargetFile; Confidence = 'high'
            })
    }
    $out.ToArray()
}
$script:ParserMap['yarn-audit'] = 'ConvertFrom-YarnAuditOutput'

function ConvertFrom-PipAuditOutput {
    # Captured real pip-audit JSON. pip-audit gives no severity, so Severity stays Unknown.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    foreach ($d in @($j.dependencies)) {
        foreach ($v in @($d.vulns)) {
            $fixed = (@($v.fix_versions) -join ', ')
            $aliases = @($v.aliases) + @($v.id)
            $out.Add(@{
                    Title = "$($v.id) in $($d.name)"; Description = $v.description; Severity = $null; Package = $d.name; Installed = $d.version
                    Fixed = $(if ($fixed) { $fixed } else { $null }); CVE = (Select-CveId $aliases); NativeId = $v.id
                    References = @($aliases | Where-Object { $_ -match '^(GHSA|PYSEC|OSV)' } | ForEach-Object { "https://osv.dev/vulnerability/$_" })
                    Remediation = $(if ($fixed) { "Upgrade $($d.name) to $fixed." } else { 'No fixed version listed.' }); File = $Context.TargetFile; Confidence = 'high'
                })
        }
    }
    $out.ToArray()
}
$script:ParserMap['pip-audit'] = 'ConvertFrom-PipAuditOutput'

function ConvertFrom-OsvScannerOutput {
    # Documentation-based (OSV-Scanner v2 JSON). Not run during development.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    foreach ($res in @($j.results)) {
        $srcPath = Get-SafeProp $res 'source' 'path'
        foreach ($pk in @($res.packages)) {
            foreach ($v in @($pk.vulnerabilities)) {
                $fixed = $null
                foreach ($aff in @($v.affected)) { foreach ($r in @($aff.ranges)) { foreach ($e in @($r.events)) { if ($e.PSObject.Properties['fixed'] -and -not $fixed) { $fixed = $e.fixed } } } }
                $sev = Get-SafeProp $v 'database_specific' 'severity'
                $cwe = @(Get-SafeProp $v 'database_specific' 'cwe_ids') | Select-Object -First 1
                $out.Add(@{
                        Title = $(if ($v.summary) { $v.summary } else { $v.id }); Description = $v.details; Severity = $sev; Package = $pk.package.name; Installed = $pk.package.version
                        Fixed = $fixed; CVE = (Select-CveId (@($v.aliases) + @($v.id))); CWE = $cwe; NativeId = $v.id
                        References = @($v.references | Select-Object -First 5 | ForEach-Object { $_.url }); File = $srcPath; Confidence = 'high'
                        Remediation = $(if ($fixed) { "Upgrade $($pk.package.name) to $fixed or later." } else { 'No fixed version listed.' })
                    })
            }
        }
    }
    $out.ToArray()
}
$script:ParserMap['osv-scanner'] = 'ConvertFrom-OsvScannerOutput'

function ConvertFrom-TrivyVulnOutput {
    # Documentation-based (Trivy JSON report schema). Not run during development.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    foreach ($r in @($j.Results)) {
        foreach ($v in @($r.Vulnerabilities)) {
            $cwe = @($v.CweIDs) | Select-Object -First 1
            $out.Add(@{
                    Title = $(if ($v.Title) { $v.Title } else { $v.VulnerabilityID }); Description = $v.Description; Severity = $v.Severity; Package = $v.PkgName
                    Installed = $v.InstalledVersion; Fixed = $v.FixedVersion; CVE = (Select-CveId @($v.VulnerabilityID)); CWE = $cwe; NativeId = $v.VulnerabilityID
                    References = @($v.PrimaryURL); File = $r.Target; Confidence = 'high'
                    Remediation = $(if ($v.FixedVersion) { "Upgrade $($v.PkgName) to $($v.FixedVersion)." } else { $null })
                })
        }
    }
    $out.ToArray()
}
$script:ParserMap['trivy-vuln'] = 'ConvertFrom-TrivyVulnOutput'

function ConvertFrom-GrypeOutput {
    # Documentation-based (Grype JSON). Not run during development.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    foreach ($m in @($j.matches)) {
        $v = $m.vulnerability
        $fixed = (@(Get-SafeProp $v 'fix' 'versions') -join ', ')
        $loc = @($m.artifact.locations | ForEach-Object { $_.path }) | Select-Object -First 1
        $out.Add(@{
                Title = "$($v.id) in $($m.artifact.name)"; Description = $v.description; Severity = $v.severity; Package = $m.artifact.name; Installed = $m.artifact.version
                Fixed = $(if ($fixed) { $fixed } else { $null }); CVE = (Select-CveId @($v.id)); NativeId = $v.id; References = @($v.dataSource); File = $loc; Confidence = 'high'
                Remediation = $(if ($fixed) { "Upgrade to $fixed." } else { $null })
            })
    }
    $out.ToArray()
}
$script:ParserMap['grype'] = 'ConvertFrom-GrypeOutput'

function ConvertFrom-CargoAuditOutput {
    # Documentation-based (cargo-audit --json). Not run during development.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    foreach ($v in @(Get-SafeProp $j 'vulnerabilities' 'list')) {
        $adv = $v.advisory
        $fixed = (@(Get-SafeProp $v 'versions' 'patched') -join ', ')
        $out.Add(@{
                Title = $adv.title; Description = $adv.description; Severity = $null; Package = $v.package.name; Installed = $v.package.version
                Fixed = $(if ($fixed) { $fixed } else { $null }); CVE = (Select-CveId (@($adv.aliases) + @($adv.id))); NativeId = $adv.id; References = @($adv.url)
                File = $Context.TargetFile; Confidence = 'high'; Remediation = $(if ($fixed) { "Upgrade $($v.package.name) to $fixed." } else { $null })
            })
    }
    $out.ToArray()
}
$script:ParserMap['cargo-audit'] = 'ConvertFrom-CargoAuditOutput'

function ConvertFrom-GovulncheckOutput {
    # Documentation-based (govulncheck -format json message stream). Not run during development.
    param([string]$Text, $Context)
    $osv = @{}
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $seen = @{}
    $msgs = @(Split-JsonStream -Text $Text | ForEach-Object { try { $_ | ConvertFrom-Json -ErrorAction Stop } catch { $null } } | Where-Object { $_ })
    foreach ($m in $msgs) { if ($m.PSObject.Properties['osv']) { $osv[$m.osv.id] = $m.osv } }
    foreach ($m in $msgs) {
        if (-not $m.PSObject.Properties['finding']) { continue }
        $f = $m.finding
        $frame = @($f.trace) | Select-Object -First 1
        $key = "$($f.osv)|$($frame.module)"
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $o = $osv[$f.osv]
        $called = @($f.trace | Where-Object { $_.PSObject.Properties['function'] }).Count -gt 0
        $out.Add(@{
                Title = $(if ($o.summary) { $o.summary } else { $f.osv }); Description = $o.details; Severity = $null; Package = $frame.module; Installed = $frame.version
                Fixed = $f.fixed_version; CVE = (Select-CveId (@($o.aliases) + @($f.osv))); NativeId = $f.osv; References = @("https://pkg.go.dev/vuln/$($f.osv)")
                File = $Context.TargetFile; Confidence = $(if ($called) { 'high' } else { 'medium' })
                Remediation = $(if ($f.fixed_version) { "Upgrade $($frame.module) to $($f.fixed_version)." } else { $null })
            })
    }
    $out.ToArray()
}
$script:ParserMap['govulncheck'] = 'ConvertFrom-GovulncheckOutput'

function ConvertFrom-ComposerAuditOutput {
    # Documentation-based (composer audit --format=json). Not run: Packagist was unreachable during development.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    if (-not $j.PSObject.Properties['advisories'] -or -not $j.advisories) { return @() }
    foreach ($pkgProp in $j.advisories.PSObject.Properties) {
        foreach ($a in @($pkgProp.Value)) {
            $out.Add(@{
                    Title = $a.title; Description = "Affected versions: $($a.affectedVersions)"; Severity = (Get-SafeProp $a 'severity'); Package = $pkgProp.Name
                    CVE = (Select-CveId @($a.cve)); NativeId = $a.advisoryId; References = @($a.link); File = $Context.TargetFile; Confidence = 'high'
                    Remediation = "Upgrade $($pkgProp.Name) outside the affected range ($($a.affectedVersions))."
                })
        }
    }
    $out.ToArray()
}
$script:ParserMap['composer-audit'] = 'ConvertFrom-ComposerAuditOutput'

function ConvertFrom-BundlerAuditOutput {
    # Documentation-based (bundler-audit check --format json). Not run during development.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    foreach ($r in @($j.results)) {
        $adv = $r.advisory
        $crit = Get-SafeProp $adv 'criticality'
        $out.Add(@{
                Title = $adv.title; Description = $adv.description; Severity = $crit; Package = $r.gem.name; Installed = $r.gem.version
                Fixed = (@($adv.patched_versions) -join ', '); CVE = $(if ($adv.cve) { "CVE-$($adv.cve -replace '^CVE-', '')" } else { $null }); NativeId = $(if ($adv.id) { $adv.id } else { $adv.ghsa })
                References = @($adv.url); File = $Context.TargetFile; Confidence = 'high'; Remediation = "Upgrade $($r.gem.name) to $(@($adv.patched_versions) -join ' or ')."
            })
    }
    $out.ToArray()
}
$script:ParserMap['bundler-audit'] = 'ConvertFrom-BundlerAuditOutput'
