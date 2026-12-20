# Parsers for static-analysis scanners.
if ($null -eq (Get-Variable -Name ParserMap -Scope Script -ErrorAction Ignore)) { $script:ParserMap = @{} }

function ConvertFrom-BanditOutput {
    # Captured real Bandit JSON.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    foreach ($r in @($j.results)) {
        $cwe = $null
        if ($r.issue_cwe -and $r.issue_cwe.id) { $cwe = "CWE-$($r.issue_cwe.id)" }
        $out.Add(@{
                Title = "$($r.test_id): $($r.test_name)"; Description = $r.issue_text; Severity = $r.issue_severity; Confidence = $r.issue_confidence; CWE = $cwe
                File = $r.filename; Line = $r.line_number; Evidence = $r.code; NativeId = $r.test_id; References = @($r.more_info)
                Remediation = 'See the Bandit test documentation linked in References.'
            })
    }
    $out.ToArray()
}
$script:ParserMap['bandit'] = 'ConvertFrom-BanditOutput'

function ConvertFrom-RuffOutput {
    # Captured real Ruff JSON. Ruff does not rate severity, so Severity stays Unknown.
    param([string]$Text, $Context)
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }
    $out = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($r in @($Text | ConvertFrom-Json -ErrorAction Stop)) {
        $out.Add(@{
                Title = "$($r.code): $($r.message)"; Description = $r.message; Severity = $null; Confidence = 'medium'
                File = $r.filename; Line = (Get-SafeProp $r 'location' 'row'); NativeId = $r.code; References = @($r.url)
                Remediation = 'See the rule documentation linked in References.'
            })
    }
    $out.ToArray()
}
$script:ParserMap['ruff'] = 'ConvertFrom-RuffOutput'

function ConvertFrom-SemgrepOutput {
    # Captured real Semgrep JSON using a local rule file.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    if (@($j.errors | Where-Object { $_.level -eq 'error' }).Count -gt 0) {
        $first = @($j.errors | Where-Object { $_.level -eq 'error' })[0]
        throw "semgrep reported an error: $(Protect-Text $first.message 200)"
    }
    foreach ($r in @($j.results)) {
        $meta = $r.extra.metadata
        $cwe = $null
        if ($meta -and $meta.PSObject.Properties['cwe']) { $cwe = (@($meta.cwe) | Select-Object -First 1) -replace '^(CWE-\d+).*$', '$1' }
        $lines = $r.extra.lines
        if ($lines -eq 'requires login') { $lines = $null }
        $conf = $null
        if ($meta -and $meta.PSObject.Properties['confidence']) { $conf = $meta.confidence }
        $out.Add(@{
                Title = ($r.check_id -split '\.')[-1]; Description = $r.extra.message; Severity = $r.extra.severity; Confidence = $conf; CWE = $cwe
                File = $r.path; Line = $r.start.line; Evidence = $lines; NativeId = $r.check_id; Remediation = $r.extra.message
            })
    }
    $out.ToArray()
}
$script:ParserMap['semgrep'] = 'ConvertFrom-SemgrepOutput'

function ConvertFrom-EslintOutput {
    # Captured real ESLint JSON (flat config with eslint-plugin-security). Messages with a null ruleId are config notices and are ignored.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($f in @($Text | ConvertFrom-Json -ErrorAction Stop)) {
        foreach ($m in @($f.messages)) {
            if (-not $m.ruleId) { if ($m.fatal) { throw "eslint fatal message: $(Protect-Text $m.message 200)" }; continue }
            $sev = if ($m.severity -eq 2) { 'High' } else { 'Medium' }
            $out.Add(@{
                    Title = $m.ruleId; Description = $m.message; Severity = $sev; Confidence = 'low'; File = $f.filePath; Line = $m.line
                    NativeId = $m.ruleId; Remediation = 'Review the flagged code path; these plugin rules are heuristics with false positives.'
                })
        }
    }
    $out.ToArray()
}
$script:ParserMap['eslint'] = 'ConvertFrom-EslintOutput'

function ConvertFrom-PmdOutput {
    # Documentation-based (PMD 7 JSON). Not run during development.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    foreach ($f in @($j.files)) {
        foreach ($v in @($f.violations)) {
            $sev = switch ([int]$v.priority) { 1 { 'High' } 2 { 'High' } 3 { 'Medium' } 4 { 'Low' } default { 'Info' } }
            $out.Add(@{ Title = $v.rule; Description = $v.description; Severity = $sev; File = $f.filename; Line = $v.beginline; NativeId = "$($v.ruleset)/$($v.rule)"; References = @($v.externalInfoUrl); Confidence = 'medium' })
        }
    }
    $out.ToArray()
}
$script:ParserMap['pmd'] = 'ConvertFrom-PmdOutput'

function ConvertFrom-SpotbugsOutput {
    # Documentation-based (SpotBugs XML withMessages). Not run during development.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $xml = [xml]$Text
    foreach ($b in @($xml.BugCollection.BugInstance)) {
        if (-not $b) { continue }
        $sev = switch ([int]$b.priority) { 1 { 'High' } 2 { 'Medium' } default { 'Low' } }
        $sl = $b.SourceLine | Select-Object -First 1
        $out.Add(@{ Title = $b.type; Description = $b.LongMessage; Severity = $sev; Confidence = 'medium'; File = $sl.sourcepath; Line = $sl.start; NativeId = $b.type })
    }
    $out.ToArray()
}
$script:ParserMap['spotbugs'] = 'ConvertFrom-SpotbugsOutput'
