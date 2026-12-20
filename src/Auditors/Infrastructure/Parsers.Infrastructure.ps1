# Parsers for infrastructure-as-code scanners.
if ($null -eq (Get-Variable -Name ParserMap -Scope Script -ErrorAction Ignore)) { $script:ParserMap = @{} }

function ConvertFrom-CheckovOutput {
    # Captured real Checkov JSON. The root is an object, or an array of objects when several frameworks match.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    foreach ($root in @($j)) {
        $failed = Get-SafeProp $root 'results' 'failed_checks'
        foreach ($c in @($failed)) {
            if (-not $c) { continue }
            $range = @($c.file_line_range)
            $out.Add(@{
                    Title = "$($c.check_id): $($c.check_name)"; Description = "Resource $($c.resource)."; Severity = $c.severity; Confidence = 'medium'
                    File = $c.file_path; Line = $(if ($range.Count -gt 0) { $range[0] } else { $null }); NativeId = "$($c.check_id)|$($c.resource)"
                    References = @($c.guideline); Remediation = 'See the guideline linked in References.'
                })
        }
    }
    $out.ToArray()
}
$script:ParserMap['checkov'] = 'ConvertFrom-CheckovOutput'

function ConvertFrom-TrivyConfigOutput {
    # Documentation-based (Trivy misconfiguration JSON). Not run during development.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    foreach ($r in @($j.Results)) {
        foreach ($m in @($r.Misconfigurations)) {
            $out.Add(@{
                    Title = "$($m.ID): $($m.Title)"; Description = $m.Description; Severity = $m.Severity; Confidence = 'medium'; File = $r.Target
                    Line = (Get-SafeProp $m 'CauseMetadata' 'StartLine'); NativeId = "$($m.ID)|$($r.Target)|$(Get-SafeProp $m 'CauseMetadata' 'StartLine')"
                    References = @($m.PrimaryURL); Remediation = $m.Resolution
                })
        }
    }
    $out.ToArray()
}
$script:ParserMap['trivy-config'] = 'ConvertFrom-TrivyConfigOutput'

function ConvertFrom-KicsOutput {
    # Documentation-based (KICS JSON report). Not run during development.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    foreach ($q in @($j.queries)) {
        foreach ($f in @($q.files)) {
            $out.Add(@{
                    Title = $q.query_name; Description = $q.description; Severity = $q.severity; Confidence = 'medium'; CWE = $(if ($q.cwe) { "CWE-$($q.cwe)" } else { $null })
                    File = $f.file_name; Line = $f.line; NativeId = "$($q.query_id)|$($f.file_name)|$($f.line)"
                    Remediation = "Expected: $($f.expected_value). Actual: $($f.actual_value)."; References = @($q.query_url)
                })
        }
    }
    $out.ToArray()
}
$script:ParserMap['kics'] = 'ConvertFrom-KicsOutput'
