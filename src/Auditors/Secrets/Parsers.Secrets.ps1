# Parsers for secret scanners. Secret values are never copied into the returned hashtables.
if ($null -eq (Get-Variable -Name ParserMap -Scope Script -ErrorAction Ignore)) { $script:ParserMap = @{} }

function ConvertFrom-GitleaksOutput {
    # Gitleaks JSON report keys (RuleID, Description, File, StartLine, Commit, ...) come from the previous classic module.
    # Run with --redact; Secret and Match are never read here.
    param([string]$Text, $Context)
    if ([string]::IsNullOrWhiteSpace($Text)) { return @() }
    $out = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($f in @($Text | ConvertFrom-Json -ErrorAction Stop)) {
        $out.Add(@{
                Title = "Potential secret: $($f.Description)"; Description = "Rule $($f.RuleID) matched in commit $($f.Commit)."; Severity = 'High'; Confidence = 'medium'
                File = $f.File; Line = $f.StartLine; NativeId = "$($f.Fingerprint)"; Evidence = $null
                Remediation = 'Rotate the credential, remove it from the working tree, and treat history as compromised. Rewriting history is a separate decision.'
                References = @('https://github.com/gitleaks/gitleaks')
            })
    }
    $out.ToArray()
}
$script:ParserMap['gitleaks'] = 'ConvertFrom-GitleaksOutput'

function ConvertFrom-TrufflehogOutput {
    # Documentation-based. The Raw, RawV2 and Redacted fields are deliberately never read.
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($line in ($Text -split "`n")) {
        if (-not $line.Trim().StartsWith('{')) { continue }
        try { $o = $line | ConvertFrom-Json -ErrorAction Stop } catch { continue }
        if (-not $o.PSObject.Properties['DetectorName']) { continue }
        $git = Get-SafeProp $o 'SourceMetadata' 'Data' 'Git'
        $fs = Get-SafeProp $o 'SourceMetadata' 'Data' 'Filesystem'
        $file = $(if ($git) { $git.file } elseif ($fs) { $fs.file } else { $null })
        $out.Add(@{
                Title = "Potential secret: $($o.DetectorName)"; Description = "Detector $($o.DetectorName); verification disabled, so validity is unknown."; Severity = 'High'; Confidence = 'low'
                File = $file; Line = $(if ($git) { $git.line } else { $null }); NativeId = "$($o.DetectorName)|$($git.commit)|$file"
                Remediation = 'Confirm whether the value is a live credential; if so rotate it.'; References = @('https://github.com/trufflesecurity/trufflehog')
            })
    }
    $out.ToArray()
}
$script:ParserMap['trufflehog'] = 'ConvertFrom-TrufflehogOutput'

function ConvertFrom-DetectSecretsOutput {
    # Captured real output. hashed_secret is deliberately not copied (SHA-1 of low-entropy secrets is guessable).
    param([string]$Text, $Context)
    $out = [System.Collections.Generic.List[hashtable]]::new()
    $j = $Text | ConvertFrom-Json -ErrorAction Stop
    if (-not $j.results) { return @() }
    foreach ($fileProp in $j.results.PSObject.Properties) {
        foreach ($s in @($fileProp.Value)) {
            $out.Add(@{
                    Title = "Potential secret: $($s.type)"; Description = 'Heuristic detection; may be a false positive. Verification is disabled.'; Severity = 'Medium'; Confidence = 'low'
                    File = $fileProp.Name; Line = $s.line_number; NativeId = "$($s.type)|$($fileProp.Name)|$($s.line_number)"
                    Remediation = 'Review the line; if it is a real credential rotate it and move it to a secret store.'; References = @('https://github.com/Yelp/detect-secrets')
                })
        }
    }
    $out.ToArray()
}
$script:ParserMap['detect-secrets'] = 'ConvertFrom-DetectSecretsOutput'
