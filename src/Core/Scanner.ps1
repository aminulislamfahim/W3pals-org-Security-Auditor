# Runs one registered scanner against one repository and returns a ScannerResult.

function New-ScannerResult {
    param($Scanner, [string]$Status, [string]$Reason = '', $Availability)
    [pscustomobject]@{
        ScannerId = $Scanner.id; ScannerName = $Scanner.name; Category = $Scanner.category
        Status = $Status; Reason = $Reason
        Version = $(if ($Availability) { $Availability.Version } else { $null })
        Targets = 0; ExitCode = $null; Seconds = 0.0
        Findings = @(); NativeReports = @(); IntegrationStatus = $Scanner.integrationStatus
    }
}

function Get-ScannerTargets {
    param($Scanner, $Run, [string]$SourceDir)
    $targets = [System.Collections.Generic.List[object]]::new()
    switch ($Scanner.runMode) {
        { $_ -in 'source', 'mirror', 'remoteRepo' } { $targets.Add([pscustomobject]@{ Dir = $SourceDir; File = $null; Rel = '.'; RelFile = $null }) }
        'perLockfileDir' {
            $names = @($Scanner.targetFiles)
            $hits = @($Run.Files | Where-Object { ($_ -split '/')[-1] -in $names -and $_ -notmatch '(^|/)(node_modules|vendor|\.git|target)/' } | Select-Object -First 25)
            foreach ($h in $hits) {
                $rel = if ($h.Contains('/')) { $h.Substring(0, $h.LastIndexOf('/')) } else { '.' }
                $dir = if ($rel -eq '.') { $SourceDir } else { Join-Path $SourceDir ($rel -replace '/', [System.IO.Path]::DirectorySeparatorChar) }
                if (@($targets | Where-Object { $_.Dir -eq $dir }).Count -eq 0) {
                    $targets.Add([pscustomobject]@{ Dir = $dir; File = (Join-Path $dir ($h -split '/')[-1]); Rel = $rel; RelFile = $h })
                }
            }
        }
        'perTargetFile' {
            $hits = @($Run.Files | Where-Object { $f = $_; @($Scanner.targetFiles | Where-Object { $f -eq $_ -or $f.EndsWith("/$_") }).Count -gt 0 -and $f -notmatch '(^|/)(node_modules|vendor|\.git)/' } | Select-Object -First 25)
            foreach ($h in $hits) {
                $rel = if ($h.Contains('/')) { $h.Substring(0, $h.LastIndexOf('/')) } else { '.' }
                $dir = if ($rel -eq '.') { $SourceDir } else { Join-Path $SourceDir ($rel -replace '/', [System.IO.Path]::DirectorySeparatorChar) }
                $targets.Add([pscustomobject]@{ Dir = $dir; File = (Join-Path $dir ($h -split '/')[-1]); Rel = $rel; RelFile = $h })
            }
        }
        'classDir' {
            foreach ($c in @($Scanner.classDirCandidates)) {
                if (@($Run.Files | Where-Object { $_.StartsWith("$c/") -and $_.EndsWith('.class') } | Select-Object -First 1).Count -gt 0) {
                    $targets.Add([pscustomobject]@{ Dir = $SourceDir; File = $null; Rel = $c; RelFile = $null; ClassDir = (Join-Path $SourceDir $c) })
                }
            }
        }
    }
    $targets.ToArray()
}

function Invoke-BuiltinScanner {
    param($Scanner, $Run, $Scan, $Availability)
    $res = New-ScannerResult -Scanner $Scanner -Status 'success' -Availability $Availability
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    if (-not $Run.Cache.ContainsKey('classic')) {
        $work = Join-Path $Scan.TempRoot "classic-$($Run.Repo.Name)"
        New-Item -ItemType Directory -Force -Path $work | Out-Null
        $opts = [pscustomobject]@{ MaxManifests = 200; UseRepoNpmrc = $false; PnpmAvailable = ([bool](Get-Command pnpm -ErrorAction SilentlyContinue) -and [bool]$Scan.AdvisoryNetwork) }
        $ctx = New-RepoContext -Repo $Run.Repo -MirrorPath $Run.MirrorPath -WorkDir $work -ReportDir $work -Options $opts
        Export-RepoManifests -Ctx $ctx
        $Run.Cache['classic'] = $ctx
    }
    $ctx = $Run.Cache['classic']
    try {
        $r = & $Scanner.entryFunction -Ctx $ctx
        if ($r.Status -eq 'na') { $res.Status = 'not_applicable'; $res.Reason = "$($r.Note)" }
        else {
            $out = foreach ($f in @($r.Records)) {
                $raw = @{ Title = $f.Title; Description = $f.Detail; Severity = $f.Severity; File = $f.File; Remediation = $f.Recommendation; NativeId = "$($f.CheckId)|$($f.SubPath)"; Confidence = 'high' }
                ConvertTo-NormalizedFinding -Raw $raw -Scanner $Scanner -Run $Run -Scan $Scan -SourceDir $null
            }
            $res.Findings = @($out)
            $res.Status = if ($res.Findings.Count -gt 0) { 'success_with_findings' } else { 'success' }
            if ($r.Note) { $res.Reason = "$($r.Note)" }
        }
    }
    catch { $res.Status = 'failed'; $res.Reason = "built-in check failed: $(Protect-Text $_.Exception.Message 200)" }
    $res.Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 2)
    $res
}

function Invoke-Scanner {
    param(
        [Parameter(Mandatory)]$Scanner,
        [Parameter(Mandatory)]$Availability,
        [Parameter(Mandatory)]$Run,
        [Parameter(Mandatory)]$Scan,
        [string]$SourceDir,
        [Parameter(Mandatory)][string]$OutDir
    )
    if ($Scanner.runMode -eq 'builtin') { return Invoke-BuiltinScanner -Scanner $Scanner -Run $Run -Scan $Scan -Availability $Availability }

    $res = New-ScannerResult -Scanner $Scanner -Status 'success' -Availability $Availability
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    $targets = @(Get-ScannerTargets -Scanner $Scanner -Run $Run -SourceDir $SourceDir)
    if ($targets.Count -eq 0) {
        $res.Status = 'not_applicable'
        $res.Reason = if ($Scanner.runMode -eq 'classDir') { 'no prebuilt class files committed; the auditor never builds untrusted code' } else { "no matching target ($(@($Scanner.targetFiles) -join ', ')) found" }
        return $res
    }
    $res.Targets = $targets.Count
    $parserFn = $script:ParserMap[$Scanner.parser]
    if (-not $parserFn) { $res.Status = 'failed'; $res.Reason = "no parser registered for '$($Scanner.parser)'"; return $res }

    $settings = Get-W3palsSettings
    $timeout = [int]$Scanner.timeoutSeconds
    $toolsDir = Get-ToolsDir
    $allFindings = [System.Collections.Generic.List[object]]::new()
    $statuses = [System.Collections.Generic.List[string]]::new()
    $notes = [System.Collections.Generic.List[string]]::new()
    $idx = 0
    foreach ($t in $targets) {
        $idx++
        $outFile = Join-Path $OutDir "native-$idx.json"
        $values = @{
            source = $SourceDir; mirror = $Run.MirrorPath; outFile = $outFile; outDir = $OutDir
            targetFile = $t.File; targetDir = $t.Dir; classDir = $t.ClassDir
            repoUrl = ($Run.Repo.Url -replace '^https?://', ''); org = $Run.Org
            semgrepRules = (Join-Path (Get-W3palsRoot) 'config/rules/semgrep/w3pals-starter.yml')
            eslintConfig = (Join-Path $toolsDir 'eslint/eslint.config.cjs')
        }
        $args = @(Expand-ScannerArguments -Template @($Scanner.args) -Values $values)
        $cwd = $null
        if ($Scanner.cwd) { $cwd = ([string]$Scanner.cwd).Replace('{source}', $SourceDir) }
        elseif ($Scanner.runMode -eq 'perLockfileDir') { $cwd = $t.Dir }
        $envMap = @{}
        if ($Scanner.env) { foreach ($p in $Scanner.env.PSObject.Properties) { $envMap[$p.Name] = [string]$p.Value } }
        if ($Scanner.tokenEnv -and $Scan.GitHubToken) { $envMap[$Scanner.tokenEnv] = $Scan.GitHubToken }

        $p = Invoke-ScannerProcess -FilePath $Availability.Path -Arguments $args -WorkingDirectory $cwd -Environment $envMap -TimeoutSeconds $timeout
        $res.Seconds += $p.Seconds
        $res.ExitCode = $p.ExitCode
        $label = if ($t.Rel -and $t.Rel -ne '.') { " [$($t.Rel)]" } else { '' }

        if ($p.TimedOut) { $statuses.Add('timed_out'); $notes.Add("timed out after ${timeout}s$label"); continue }
        if ($p.Error) { $statuses.Add('failed'); $notes.Add("could not start$label : $(Protect-Text $p.Error 160)"); continue }
        if ($Scanner.notApplicableExitCodes -and ($p.ExitCode -in @($Scanner.notApplicableExitCodes))) { $statuses.Add('not_applicable'); $notes.Add("scanner found no supported packages$label"); continue }
        $okCodes = @($Scanner.successExitCodes); $findCodes = @($Scanner.findingExitCodes)
        if ($p.ExitCode -notin $okCodes -and $p.ExitCode -notin $findCodes) {
            $statuses.Add('failed'); $notes.Add("exit code $($p.ExitCode)$label : $(Protect-Text $p.StdErr 200)"); continue
        }

        # ---- read native output
        $text = $null
        switch ($Scanner.outputMode) {
            'stdout' { $text = $p.StdOut }
            'file' { if (Test-Path -LiteralPath $outFile) { $text = Get-Content -LiteralPath $outFile -Raw -Encoding utf8 } }
            'dirFile' { $f = Join-Path $OutDir $Scanner.outputFileName; if (Test-Path -LiteralPath $f) { $text = Get-Content -LiteralPath $f -Raw -Encoding utf8; $outFile = $f } }
        }
        if ($null -eq $text -or ($text.Trim() -eq '' -and $Scanner.outputMode -ne 'stdout' -and $Scanner.id -notin @('ruff', 'gitleaks'))) {
            $statuses.Add('failed'); $notes.Add("no output produced$label"); continue
        }
        $ctxObj = [pscustomobject]@{ Target = $t.Rel; TargetFile = $t.RelFile; SourceDir = $SourceDir }
        try { $raws = @(& $parserFn -Text $text -Context $ctxObj) }
        catch {
            $statuses.Add('failed'); $notes.Add("could not parse output$label : $(Protect-Text $_.Exception.Message 200)")
            if ($Scanner.rawOutputSensitive -and (Test-Path -LiteralPath $outFile)) { Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue }
            continue
        }

        # ---- persist native output unless it may contain secrets
        if (-not $Scanner.rawOutputSensitive) {
            $keep = Join-Path $OutDir "native-$idx.json"
            if ($Scanner.outputMode -eq 'stdout') { [System.IO.File]::WriteAllText($keep, $text, [System.Text.UTF8Encoding]::new($false)) }
            $res.NativeReports += (Split-Path -Leaf $keep)
        }
        elseif (Test-Path -LiteralPath $outFile) { Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue }

        foreach ($r in $raws) { $allFindings.Add((ConvertTo-NormalizedFinding -Raw $r -Scanner $Scanner -Run $Run -Scan $Scan -SourceDir $SourceDir)) }

        if ($p.ExitCode -in $findCodes -and $raws.Count -eq 0 -and -not $Scanner.findingsFromOutput) {
            $statuses.Add('failed'); $notes.Add("exit code $($p.ExitCode) signals findings but none could be read$label"); continue
        }
        $statuses.Add($(if ($raws.Count -gt 0) { 'success_with_findings' } else { 'success' }))
    }

    $res.Findings = @($allFindings | Sort-Object { - (Get-SeverityRankN $_.Severity) }, FilePath, Line)
    $res.Reason = ($notes | Select-Object -First 3) -join '; '
    $res.Status = if ($statuses -contains 'timed_out') { 'timed_out' }
    elseif ($statuses -contains 'failed') { 'failed' }
    elseif ($statuses.Count -gt 0 -and @($statuses | Where-Object { $_ -ne 'not_applicable' }).Count -eq 0) { 'not_applicable' }
    elseif ($allFindings.Count -gt 0) { 'success_with_findings' }
    else { 'success' }
    $res
}
