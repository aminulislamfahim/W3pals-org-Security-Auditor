# Finding normalization, severity mapping and redaction.

# Initialize the scanner parser registry.
$script:ParserMap = @{}

# this line had problem so I edited it if (-not $script:ParserMap) { $script:ParserMap = @{} }

function Get-SafeProp {
    <# Null-safe nested property access: Get-SafeProp $obj 'a' 'b' #>
    param($Obj, [Parameter(ValueFromRemainingArguments)][string[]]$Path)
    foreach ($p in $Path) {
        if ($null -eq $Obj) { return $null }
        $prop = $Obj.PSObject.Properties[$p]
        if (-not $prop) { return $null }
        $Obj = $prop.Value
    }
    $Obj
}

function ConvertTo-NormalizedSeverity {
    param($Value)
    if ($null -eq $Value) { return 'Unknown' }
    switch -Regex (([string]$Value).Trim().ToLowerInvariant()) {
        '^(critical)$' { 'Critical'; break }
        '^(high|error|important|serious)$' { 'High'; break }
        '^(medium|moderate|warning|warn)$' { 'Medium'; break }
        '^(low|minor)$' { 'Low'; break }
        '^(info|informational|note|none)$' { 'Info'; break }
        default { 'Unknown' }
    }
}

function Get-SeverityRankN {
    param([string]$Severity)
    switch ($Severity) { 'Critical' { 5 } 'High' { 4 } 'Medium' { 3 } 'Low' { 2 } 'Info' { 1 } default { 0 } }
}

$script:RedactionPatterns = @(
    '(?i)-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)',
    '\bAKIA[0-9A-Z]{16}\b',
    '\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b',
    '\bgithub_pat_[A-Za-z0-9_]{20,}\b',
    '\bxox[abprs]-[A-Za-z0-9-]{10,}\b',
    '\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b',
    '\bAIza[0-9A-Za-z_-]{30,}\b',
    '(?i)\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b',
    '(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|auth)[A-Za-z0-9_]*\s*[:=]\s*)["'']?[^\s"'',;]{4,}["'']?',
    '(?i)(://[^/\s:@]+:)[^@\s/]{3,}(@)'
)

function Protect-Text {
    <# Masks credential-shaped strings and truncates. Applied to every free-text field written to a report. #>
    param($Text, [int]$Max = 240)
    if ($null -eq $Text) { return $null }
    $t = [string]$Text
    foreach ($p in $script:RedactionPatterns) {
        $t = [regex]::Replace($t, $p, { param($m) if ($m.Groups.Count -gt 1 -and $m.Groups[1].Success) { $m.Groups[1].Value + '[REDACTED]' + $(if ($m.Groups.Count -gt 2 -and $m.Groups[2].Success) { $m.Groups[2].Value } else { '' }) } else { '[REDACTED]' } })
    }
    $t = ($t -replace '[\r\n]+', ' ').Trim()
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) + '...' }
    $t
}

function New-FindingId {
    param([string[]]$Parts)
    $bytes = [System.Text.Encoding]::UTF8.GetBytes(($Parts -join '|'))
    $hash = [System.Security.Cryptography.SHA256]::HashData($bytes)
    ([BitConverter]::ToString($hash).Replace('-', '').Substring(0, 16)).ToLowerInvariant()
}

$script:ExtLang = @{ '.py' = 'python'; '.js' = 'javascript'; '.jsx' = 'javascript'; '.mjs' = 'javascript'; '.cjs' = 'javascript'; '.ts' = 'typescript'; '.tsx' = 'typescript'; '.go' = 'go'; '.rs' = 'rust'; '.php' = 'php'; '.rb' = 'ruby'; '.java' = 'java'; '.tf' = 'terraform'; '.cs' = 'csharp' }

function ConvertTo-RepoRelativePath {
    param([string]$Path, [string]$SourceDir)
    if ([string]::IsNullOrEmpty($Path)) { return $null }
    $p = $Path -replace '\\', '/'
    if ($SourceDir) {
        $s = ($SourceDir -replace '\\', '/').TrimEnd('/') + '/'
        if ($p.StartsWith($s, [StringComparison]::OrdinalIgnoreCase)) { $p = $p.Substring($s.Length) }
    }
    $p = $p -replace '^\./', ''
    $p.TrimStart('/')
}

function ConvertTo-NormalizedFinding {
    <#
    .SYNOPSIS
        Builds the 27-field normalized record. Unavailable data stays $null; nothing is invented.
    .PARAMETER Raw
        Hashtable with any of: Title, Description, Severity, Confidence, CVE, CWE, Package, Installed, Fixed,
        File, Line, Evidence, Remediation, References (array), NativeId.
    #>
    param([hashtable]$Raw, $Scanner, $Run, $Scan, [string]$SourceDir)
    $isSecret = $Scanner.category -eq 'Secrets'
    $file = ConvertTo-RepoRelativePath -Path $Raw.File -SourceDir $SourceDir
    $lang = $null
    if ($file) { $ext = [System.IO.Path]::GetExtension($file).ToLowerInvariant(); if ($script:ExtLang.ContainsKey($ext)) { $lang = $script:ExtLang[$ext] } }
    if (-not $lang) { $lang = $Run.Tech.PrimaryLanguage }
    $evidence = if ($isSecret) { '[REDACTED]' } else { Protect-Text $Raw.Evidence 200 }
    $refs = @($Raw.References | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -First 8)
    $id = New-FindingId -Parts @($Scanner.id, $Run.Repo.FullName, [string]$Raw.NativeId, $file, [string]$Raw.Line, [string]$Raw.Package, [string]$Raw.Title)
    [pscustomobject][ordered]@{
        FindingId          = $id
        ScannerId          = $Scanner.id
        ScannerName        = $Scanner.name
        Organization       = $Run.Org
        Repository         = $Run.Repo.Name
        RepositoryUrl      = $Run.Repo.Url
        Branch             = $Run.Branch
        Commit             = $Run.Commit
        Language           = $lang
        Framework          = $Run.Tech.Framework
        AuditCategory      = $Scanner.category
        Title              = Protect-Text $Raw.Title 200
        Description        = Protect-Text $Raw.Description 600
        Severity           = ConvertTo-NormalizedSeverity $Raw.Severity
        Confidence         = if ($Raw.Confidence) { ([string]$Raw.Confidence).ToLowerInvariant() } else { $null }
        CVE                = if ($Raw.CVE) { [string]$Raw.CVE } else { $null }
        CWE                = if ($Raw.CWE) { [string]$Raw.CWE } else { $null }
        AffectedPackage    = if ($Raw.Package) { [string]$Raw.Package } else { $null }
        InstalledVersion   = if ($Raw.Installed) { [string]$Raw.Installed } else { $null }
        FixedVersion       = if ($Raw.Fixed) { [string]$Raw.Fixed } else { $null }
        FilePath           = $file
        Line               = if ($null -ne $Raw.Line -and "$($Raw.Line)" -match '^\d+$') { [int]$Raw.Line } else { $null }
        RedactedEvidence   = $evidence
        Remediation        = Protect-Text $Raw.Remediation 400
        References         = ($refs -join ' ')
        DetectionTimestamp = $Scan.Timestamp
        ScanId             = $Scan.Id
    }
}

function Select-CveId {
    param($Values)
    foreach ($v in @($Values)) { if ($v -match '^CVE-\d{4}-\d{4,}$') { return $v } }
    $null
}

function Split-JsonStream {
    <# Splits concatenated top-level JSON objects (govulncheck style) into separate strings. #>
    param([string]$Text)
    $depth = 0; $inStr = $false; $esc = $false; $start = -1
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $c = $Text[$i]
        if ($inStr) {
            if ($esc) { $esc = $false } elseif ($c -eq '\') { $esc = $true } elseif ($c -eq '"') { $inStr = $false }
            continue
        }
        if ($c -eq '"') { $inStr = $true }
        elseif ($c -eq '{') { if ($depth -eq 0) { $start = $i }; $depth++ }
        elseif ($c -eq '}') { $depth--; if ($depth -eq 0 -and $start -ge 0) { $Text.Substring($start, $i - $start + 1); $start = -1 } }
    }
}
