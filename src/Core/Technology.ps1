# Technology detection engine. Detect-*.ps1 files declare which technology IDs they cover;
# evidence rules live in config/technology-mapping.json.

$script:FrameworkIds = @('nextjs', 'react', 'vue', 'angular', 'django', 'flask', 'fastapi', 'laravel', 'symfony', 'spring', 'rails', 'kubernetes', 'helm')

function Read-RepoText {
    <# Reads one file from the default branch of the mirror (read only). Returns $null if missing or too large. #>
    param($Run, [string]$Path, [int]$MaxBytes = 1048576)
    $key = $Path
    if ($Run.TextCache.ContainsKey($key)) { return $Run.TextCache[$key] }
    $r = Invoke-Native -File 'git' -Arguments @('-C', $Run.MirrorPath, 'show', "refs/heads/$($Run.Branch):$Path")
    $text = $null
    if ($r.ExitCode -eq 0 -and $r.StdOut.Length -le $MaxBytes) { $text = $r.StdOut }
    $Run.TextCache[$key] = $text
    $text
}

function Get-RepoFilesByName {
    param($Run, [string]$Name)
    @($Run.Files | Where-Object { ($_ -split '/')[-1] -ieq $Name -and $_ -notmatch '(^|/)(node_modules|vendor|\.git)/' })
}

function Get-RepoFilesByGlob {
    param($Run, [string]$Glob)
    @($Run.Files | Where-Object { ($_ -split '/')[-1] -like $Glob -and $_ -notmatch '(^|/)(node_modules|vendor|\.git)/' })
}

function Get-DeclaredNpmDependencies {
    param($Run)
    if ($Run.Cache.ContainsKey('npmDeps')) { return $Run.Cache['npmDeps'] }
    $names = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $files = @(Get-RepoFilesByName -Run $Run -Name 'package.json' | Select-Object -First 30)
    foreach ($f in $files) {
        $t = Read-RepoText -Run $Run -Path $f
        if (-not $t) { continue }
        try { $j = $t | ConvertFrom-Json -ErrorAction Stop } catch { continue }
        foreach ($section in 'dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies') {
            if ($j.PSObject.Properties[$section] -and $j.$section) {
                foreach ($p in $j.$section.PSObject.Properties) { [void]$names.Add($p.Name) }
            }
        }
    }
    $Run.Cache['npmDeps'] = $names
    $names
}

function Get-DeclaredComposerDependencies {
    param($Run)
    if ($Run.Cache.ContainsKey('phpDeps')) { return $Run.Cache['phpDeps'] }
    $names = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($f in @(Get-RepoFilesByName -Run $Run -Name 'composer.json' | Select-Object -First 10)) {
        $t = Read-RepoText -Run $Run -Path $f
        if (-not $t) { continue }
        try { $j = $t | ConvertFrom-Json -ErrorAction Stop } catch { continue }
        foreach ($section in 'require', 'require-dev') {
            if ($j.PSObject.Properties[$section] -and $j.$section) { foreach ($p in $j.$section.PSObject.Properties) { [void]$names.Add($p.Name) } }
        }
    }
    $Run.Cache['phpDeps'] = $names
    $names
}

function Test-PythonDependency {
    param($Run, [string]$Name)
    $files = @($Run.Files | Where-Object { ($_ -split '/')[-1] -imatch '^(requirements.*\.txt|pyproject\.toml|Pipfile|setup\.py|setup\.cfg)$' } | Select-Object -First 15)
    $pattern = '(?im)(^|["''\s,=])' + [regex]::Escape($Name) + '([\s=<>~!\[;"'',]|$)'
    foreach ($f in $files) {
        $t = Read-RepoText -Run $Run -Path $f
        if ($t -and $t -match $pattern) { return $f }
    }
    $null
}

function Get-MappingEvidence {
    param($Run, [Parameter(Mandatory)][string[]]$TechIds)
    $map = Read-W3palsConfig 'technology-mapping'
    foreach ($tech in $map.technologies | Where-Object { $_.id -in $TechIds }) {
        $items = [System.Collections.Generic.List[object]]::new()
        foreach ($ev in $tech.evidence) {
            if ($ev.PSObject.Properties['file']) {
                $hits = @(Get-RepoFilesByName -Run $Run -Name $ev.file)
                if ($ev.file -like '*/*') { $hits = @($Run.Files | Where-Object { $_ -ieq $ev.file -or $_ -like "*/$($ev.file)" }) }
                foreach ($h in ($hits | Select-Object -First 3)) { $items.Add([pscustomobject]@{ Weight = $ev.weight; Text = "file: $h" }) }
            }
            elseif ($ev.PSObject.Properties['glob']) {
                $hits = @(Get-RepoFilesByGlob -Run $Run -Glob $ev.glob)
                if ($hits.Count -gt 0) { $items.Add([pscustomobject]@{ Weight = $ev.weight; Text = "$($hits.Count) file(s) matching $($ev.glob)" }) }
            }
            elseif ($ev.PSObject.Properties['dependency']) {
                if ((Get-DeclaredNpmDependencies -Run $Run).Contains($ev.dependency)) { $items.Add([pscustomobject]@{ Weight = $ev.weight; Text = "npm dependency: $($ev.dependency)" }) }
            }
            elseif ($ev.PSObject.Properties['phpdep']) {
                if ((Get-DeclaredComposerDependencies -Run $Run).Contains($ev.phpdep)) { $items.Add([pscustomobject]@{ Weight = $ev.weight; Text = "composer dependency: $($ev.phpdep)" }) }
            }
            elseif ($ev.PSObject.Properties['pydep']) {
                $f = Test-PythonDependency -Run $Run -Name $ev.pydep
                if ($f) { $items.Add([pscustomobject]@{ Weight = $ev.weight; Text = "python dependency '$($ev.pydep)' in $f" }) }
            }
            elseif ($ev.PSObject.Properties['textMatch']) {
                $tm = $ev.textMatch
                $cands = if ($tm.PSObject.Properties['file']) { @(Get-RepoFilesByName -Run $Run -Name $tm.file) } else { @(Get-RepoFilesByGlob -Run $Run -Glob $tm.glob) }
                foreach ($c in ($cands | Select-Object -First 12)) {
                    $t = Read-RepoText -Run $Run -Path $c
                    if ($t -and [regex]::IsMatch($t, $tm.pattern, 'Multiline')) { $items.Add([pscustomobject]@{ Weight = $ev.weight; Text = "pattern match in $c" }); break }
                }
            }
        }
        [pscustomobject]@{ Id = $tech.id; Label = $tech.label; Evidence = $items.ToArray() }
    }
}

function Resolve-TechnologyResult {
    <# Turns raw evidence into a detection with a confidence level. Frameworks need at least medium evidence. #>
    param($Raw)
    $ev = @($Raw.Evidence)
    if ($ev.Count -eq 0) { return $null }
    $high = @($ev | Where-Object Weight -eq 'high').Count
    $med = @($ev | Where-Object Weight -eq 'medium').Count
    $confidence = if ($high -ge 1 -or $med -ge 2) { 'high' } elseif ($med -eq 1) { 'medium' } else { 'low' }
    if ($Raw.Id -in $script:FrameworkIds -and $confidence -eq 'low') { return $null }
    [pscustomobject]@{ Id = $Raw.Id; Label = $Raw.Label; Confidence = $confidence; Evidence = @($ev | ForEach-Object { $_.Text } | Select-Object -Unique) }
}

function Get-RepositoryTechnologies {
    param([Parameter(Mandatory)]$Run)
    $detectors = @('Detect-JavaScript', 'Detect-TypeScript', 'Detect-Python', 'Detect-Go', 'Detect-Rust', 'Detect-PHP', 'Detect-Ruby', 'Detect-Java', 'Detect-Containers', 'Detect-IaC')
    $found = [System.Collections.Generic.List[object]]::new()
    foreach ($d in $detectors) {
        foreach ($raw in @(& $d -Run $Run)) {
            $res = Resolve-TechnologyResult -Raw $raw
            if ($res) { $found.Add($res) }
        }
    }
    $found.ToArray()
}

function Get-TechnologyProfile {
    param($Detected)
    $ids = @($Detected | ForEach-Object { $_.Id })
    $implied = (Read-W3palsConfig 'technology-mapping').impliedBy
    $all = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($i in $ids) { [void]$all.Add($i) }
    foreach ($parent in $implied.PSObject.Properties) {
        foreach ($child in $parent.Value) { if ($all.Contains($child)) { [void]$all.Add($parent.Name) } }
    }
    $langs = @('javascript', 'typescript', 'python', 'go', 'rust', 'php', 'ruby', 'java')
    $fw = @($Detected | Where-Object { $_.Id -in $script:FrameworkIds })
    [pscustomobject]@{
        Detected         = @($Detected)
        Ids              = @($all)
        Languages        = @($Detected | Where-Object { $_.Id -in $langs } | ForEach-Object { $_.Id })
        Frameworks       = @($fw | ForEach-Object { $_.Id })
        PrimaryLanguage  = ($Detected | Where-Object { $_.Id -in $langs } | Sort-Object { switch ($_.Confidence) { 'high' { 0 } 'medium' { 1 } default { 2 } } } | Select-Object -First 1).Id
        Framework        = ($fw | Sort-Object { switch ($_.Confidence) { 'high' { 0 } 'medium' { 1 } default { 2 } } } | Select-Object -First 1).Id
    }
}
