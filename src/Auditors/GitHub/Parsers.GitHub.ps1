# Parsers for GitHub posture scanners.
if ($null -eq (Get-Variable -Name ParserMap -Scope Script -ErrorAction Ignore)) { $script:ParserMap = @{} }

function ConvertFrom-ScorecardOutput {
    # Documentation-based (Scorecard JSON). Not run during development.
    # Scorecard rates checks 0-10, not severity. The severity here is derived by this project:
    # score 0-3 High, 4-6 Medium, 7-9 Low; -1 (not applicable) and 10 produce no finding.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    foreach ($c in @($j.checks)) {
        $s = [int]$c.score
        if ($s -lt 0 -or $s -ge 10) { continue }
        $sev = if ($s -le 3) { 'High' } elseif ($s -le 6) { 'Medium' } else { 'Low' }
        $out.Add(@{
                Title = "Scorecard $($c.name): $s/10"; Description = "$($c.reason) (severity derived from score by W3pals auditor, not by Scorecard)"; Severity = $sev; Confidence = 'medium'
                NativeId = $c.name; References = @($c.documentation.url); Remediation = 'See the Scorecard check documentation.'
            })
    }
    $out.ToArray()
}
$script:ParserMap['scorecard'] = 'ConvertFrom-ScorecardOutput'

function ConvertFrom-LegitifyOutput {
    # NOT IMPLEMENTED: the Legitify JSON schema was not verified during development, and guessing it could hide findings.
    # The scanner still runs and its raw report is saved; the result is reported as 'failed' so it is never mistaken for a clean scan.
    param([string]$Text, $Context)
    throw 'Parser for Legitify output is not implemented; the raw report was saved for manual review.'
}
$script:ParserMap['legitify'] = 'ConvertFrom-LegitifyOutput'
