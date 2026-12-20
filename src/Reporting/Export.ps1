# Report writers. All CSV is UTF-8 (with BOM for spreadsheet compatibility), RFC 4180 escaped by Export-Csv,
# and protected against formula injection. Secrets never reach these functions: findings are redacted upstream.

$script:FindingColumns2 = @('FindingId', 'ScannerId', 'ScannerName', 'Organization', 'Repository', 'RepositoryUrl', 'Branch', 'Commit', 'Language', 'Framework', 'AuditCategory', 'Title', 'Description', 'Severity', 'Confidence', 'CVE', 'CWE', 'AffectedPackage', 'InstalledVersion', 'FixedVersion', 'FilePath', 'Line', 'RedactedEvidence', 'Remediation', 'References', 'DetectionTimestamp', 'ScanId')
$script:ModuleStatusColumns = @('Repository', 'ScannerId', 'ScannerName', 'Category', 'Status', 'Version', 'Targets', 'Findings', 'Seconds', 'Reason', 'IntegrationStatus')
$script:RepoStatusColumns = @('Repository', 'Archived', 'Branch', 'Commit', 'Status', 'PrimaryLanguage', 'Framework', 'Technologies', 'Findings', 'Critical', 'High', 'Medium', 'Low', 'ScannersRun', 'ScannersFailed', 'ScannersNotInstalled', 'Seconds', 'Note')

function Protect-CsvValue {
    param($Value)
    if ($Value -is [string] -and $Value -match '^[=+\-@\t\r]') { return "'" + $Value }
    $Value
}

function Export-CsvReport {
    param([Parameter(Mandatory)][string]$Path, $Records, [Parameter(Mandatory)][string[]]$Columns)
    $recs = @($Records | Where-Object { $_ })
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    if ($recs.Count -eq 0) {
        [System.IO.File]::WriteAllText($Path, (($Columns | ForEach-Object { '"' + $_ + '"' }) -join ',') + "`r`n", [System.Text.UTF8Encoding]::new($true))
        return
    }
    $rows = foreach ($r in $recs) {
        $o = [ordered]@{}
        foreach ($c in $Columns) { $o[$c] = Protect-CsvValue $r.$c }
        [pscustomobject]$o
    }
    $rows | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding utf8BOM
}

function Export-JsonReport {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Data, [int]$Depth = 8)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $json = $Data | ConvertTo-Json -Depth $Depth
    [System.IO.File]::WriteAllText($Path, $json, [System.Text.UTF8Encoding]::new($false))
}

function Get-SeverityCounts {
    param($Findings)
    $f = @($Findings | Where-Object { $_ })
    [ordered]@{
        total    = $f.Count
        critical = @($f | Where-Object Severity -eq 'Critical').Count
        high     = @($f | Where-Object Severity -eq 'High').Count
        medium   = @($f | Where-Object Severity -eq 'Medium').Count
        low      = @($f | Where-Object Severity -eq 'Low').Count
        info     = @($f | Where-Object Severity -eq 'Info').Count
        unknown  = @($f | Where-Object Severity -eq 'Unknown').Count
    }
}

function Export-ScannerReport {
    <# Writes report.json and report.csv for one scanner in one repository. #>
    param([Parameter(Mandatory)]$Result, [Parameter(Mandatory)][string]$Dir)
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $doc = [ordered]@{
        scanner = $Result.ScannerId; scannerName = $Result.ScannerName; category = $Result.Category
        status = $Result.Status; reason = $Result.Reason; version = $Result.Version; targets = $Result.Targets
        exitCode = $Result.ExitCode; seconds = $Result.Seconds; integrationStatus = $Result.IntegrationStatus
        nativeReports = @($Result.NativeReports); severity = (Get-SeverityCounts $Result.Findings)
        findings = @($Result.Findings)
    }
    Export-JsonReport -Path (Join-Path $Dir 'report.json') -Data $doc -Depth 6
    Export-CsvReport -Path (Join-Path $Dir 'report.csv') -Records $Result.Findings -Columns $script:FindingColumns2
}

function Get-RepoStatusRecord {
    param($RepoResult)
    $c = Get-SeverityCounts $RepoResult.Findings
    [pscustomobject][ordered]@{
        Repository = $RepoResult.FullName; Archived = $RepoResult.Archived; Branch = $RepoResult.Branch; Commit = $RepoResult.Commit; Status = $RepoResult.Status
        PrimaryLanguage = $RepoResult.Tech.PrimaryLanguage; Framework = $RepoResult.Tech.Framework
        Technologies = (@($RepoResult.Tech.Detected | ForEach-Object { "$($_.Id)($($_.Confidence))" }) -join ' ')
        Findings = $c.total; Critical = $c.critical; High = $c.high; Medium = $c.medium; Low = $c.low
        ScannersRun = @($RepoResult.Scanners | Where-Object { $_.Status -in 'success', 'success_with_findings', 'failed', 'timed_out' }).Count
        ScannersFailed = @($RepoResult.Scanners | Where-Object { $_.Status -in 'failed', 'timed_out' }).Count
        ScannersNotInstalled = @($RepoResult.Scanners | Where-Object { $_.Status -eq 'not_installed' }).Count
        Seconds = $RepoResult.Seconds; Note = $RepoResult.Note
    }
}

function Export-RepositorySummary {
    param([Parameter(Mandatory)]$RepoResult, [Parameter(Mandatory)][string]$Dir)
    $rec = Get-RepoStatusRecord -RepoResult $RepoResult
    $mods = foreach ($s in $RepoResult.Scanners) {
        [pscustomobject][ordered]@{ Repository = $RepoResult.FullName; ScannerId = $s.ScannerId; ScannerName = $s.ScannerName; Category = $s.Category; Status = $s.Status; Version = $s.Version; Targets = $s.Targets; Findings = @($s.Findings).Count; Seconds = $s.Seconds; Reason = $s.Reason; IntegrationStatus = $s.IntegrationStatus }
    }
    $doc = [ordered]@{
        repository = $rec; severity = (Get-SeverityCounts $RepoResult.Findings)
        technologies = @($RepoResult.Tech.Detected | ForEach-Object { [ordered]@{ id = $_.Id; confidence = $_.Confidence; evidence = @($_.Evidence) } })
        scanners = @($mods)
        notice = 'A scanner that is not_installed, skipped, failed or timed_out did not assess this repository. Absence of findings from such a scanner is not evidence of safety.'
    }
    Export-JsonReport -Path (Join-Path $Dir 'summary.json') -Data $doc -Depth 6
    Export-CsvReport -Path (Join-Path $Dir 'summary.csv') -Records $mods -Columns $script:ModuleStatusColumns
}

function ConvertTo-HtmlText { param($Value) [System.Net.WebUtility]::HtmlEncode([string]$Value) }

function Export-HtmlSummary {
    <# Self-contained HTML (no scripts, no external resources). Every value is HTML-encoded. #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Meta, $RepoRecords, $ModuleRecords, $Findings)
    $c = Get-SeverityCounts $Findings
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">')
    [void]$sb.AppendLine("<title>Security audit - $(ConvertTo-HtmlText $Meta.Organization)</title>")
    [void]$sb.AppendLine('<style>body{font:14px/1.5 system-ui,sans-serif;margin:2rem;color:#1a1a1a}h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem}table{border-collapse:collapse;width:100%;margin:.5rem 0}th,td{border:1px solid #ddd;padding:4px 8px;text-align:left;vertical-align:top}th{background:#f4f4f4}.n{font-size:12px;color:#555}.bad{color:#a32d2d}.warn{color:#854f0b}.ok{color:#3b6d11}.box{border:1px solid #ccc;padding:.6rem 1rem;background:#fafafa}code{background:#f0f0f0;padding:0 3px}</style></head><body>')
    [void]$sb.AppendLine("<h1>Security audit report: $(ConvertTo-HtmlText $Meta.Organization)</h1>")
    [void]$sb.AppendLine("<p class=n>Run $(ConvertTo-HtmlText $Meta.RunId) &middot; generated $(ConvertTo-HtmlText $Meta.GeneratedAt) &middot; profile $(ConvertTo-HtmlText $Meta.Profile) &middot; results stay on this machine.</p>")
    [void]$sb.AppendLine('<div class=box><strong>Read this first.</strong> This report lists what the installed scanners reported. Scanners marked <code>not_installed</code>, <code>skipped</code>, <code>failed</code> or <code>timed_out</code> did not assess that repository; their absence of findings is not a clean result. Secret values are redacted.</div>')
    [void]$sb.AppendLine("<h2>Findings by severity</h2><p>Total $($c.total): Critical $($c.critical), High $($c.high), Medium $($c.medium), Low $($c.low), Info $($c.info), Unknown $($c.unknown).</p>")
    [void]$sb.AppendLine('<h2>Repositories</h2><table><tr><th>Repository</th><th>Status</th><th>Language</th><th>Framework</th><th>Findings</th><th>Crit</th><th>High</th><th>Failed</th><th>Not installed</th></tr>')
    foreach ($r in @($RepoRecords)) {
        $cls = switch ($r.Status) { 'complete' { 'ok' } 'incomplete' { 'warn' } default { 'bad' } }
        [void]$sb.AppendLine("<tr><td>$(ConvertTo-HtmlText $r.Repository)</td><td class=$cls>$(ConvertTo-HtmlText $r.Status)</td><td>$(ConvertTo-HtmlText $r.PrimaryLanguage)</td><td>$(ConvertTo-HtmlText $r.Framework)</td><td>$($r.Findings)</td><td>$($r.Critical)</td><td>$($r.High)</td><td>$($r.ScannersFailed)</td><td>$($r.ScannersNotInstalled)</td></tr>")
    }
    [void]$sb.AppendLine('</table><h2>Scanner status</h2><table><tr><th>Repository</th><th>Scanner</th><th>Status</th><th>Findings</th><th>Reason</th></tr>')
    foreach ($m in @($ModuleRecords)) {
        $cls = switch ($m.Status) { 'success' { 'ok' } 'success_with_findings' { 'warn' } 'not_applicable' { '' } default { 'bad' } }
        [void]$sb.AppendLine("<tr><td>$(ConvertTo-HtmlText $m.Repository)</td><td>$(ConvertTo-HtmlText $m.ScannerId)</td><td class=$cls>$(ConvertTo-HtmlText $m.Status)</td><td>$($m.Findings)</td><td>$(ConvertTo-HtmlText $m.Reason)</td></tr>")
    }
    $top = @($Findings | Sort-Object { - (Get-SeverityRankN $_.Severity) } | Select-Object -First 500)
    [void]$sb.AppendLine("</table><h2>Findings (top $($top.Count) by severity; full list in all-findings.csv)</h2><table><tr><th>Severity</th><th>Repository</th><th>Scanner</th><th>Title</th><th>Location</th><th>Package</th><th>CVE</th></tr>")
    foreach ($f in $top) {
        $loc = if ($f.FilePath) { "$($f.FilePath)$(if ($f.Line) { ':' + $f.Line })" } else { '' }
        $pkg = if ($f.AffectedPackage) { "$($f.AffectedPackage) $($f.InstalledVersion)" } else { '' }
        [void]$sb.AppendLine("<tr><td>$(ConvertTo-HtmlText $f.Severity)</td><td>$(ConvertTo-HtmlText $f.Repository)</td><td>$(ConvertTo-HtmlText $f.ScannerId)</td><td>$(ConvertTo-HtmlText $f.Title)</td><td>$(ConvertTo-HtmlText $loc)</td><td>$(ConvertTo-HtmlText $pkg)</td><td>$(ConvertTo-HtmlText $f.CVE)</td></tr>")
    }
    [void]$sb.AppendLine('</table></body></html>')
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), [System.Text.UTF8Encoding]::new($false))
}

function Export-ConsolidatedReport {
    <# Writes the full report tree under RunDir. RepoResults: RepoResult[]; OrgResults: ScannerResult[] (organization-level). #>
    param([Parameter(Mandatory)][string]$RunDir, [Parameter(Mandatory)]$Meta, [Parameter(Mandatory)]$RepoResults, $OrgResults = @())
    $cons = Join-Path $RunDir 'consolidated'
    New-Item -ItemType Directory -Force -Path $cons | Out-Null
    $all = [System.Collections.Generic.List[object]]::new()
    $mods = [System.Collections.Generic.List[object]]::new()
    $repoRecs = [System.Collections.Generic.List[object]]::new()
    foreach ($rr in @($RepoResults)) {
        foreach ($f in @($rr.Findings)) { $all.Add($f) }
        foreach ($s in @($rr.Scanners)) {
            $mods.Add([pscustomobject][ordered]@{ Repository = $rr.FullName; ScannerId = $s.ScannerId; ScannerName = $s.ScannerName; Category = $s.Category; Status = $s.Status; Version = $s.Version; Targets = $s.Targets; Findings = @($s.Findings).Count; Seconds = $s.Seconds; Reason = $s.Reason; IntegrationStatus = $s.IntegrationStatus })
        }
        $repoRecs.Add((Get-RepoStatusRecord -RepoResult $rr))
    }
    foreach ($s in @($OrgResults)) {
        foreach ($f in @($s.Findings)) { $all.Add($f) }
        $mods.Add([pscustomobject][ordered]@{ Repository = "$($Meta.Organization) (organization)"; ScannerId = $s.ScannerId; ScannerName = $s.ScannerName; Category = $s.Category; Status = $s.Status; Version = $s.Version; Targets = $s.Targets; Findings = @($s.Findings).Count; Seconds = $s.Seconds; Reason = $s.Reason; IntegrationStatus = $s.IntegrationStatus })
    }
    $sorted = @($all | Sort-Object { - (Get-SeverityRankN $_.Severity) }, Repository, FilePath)
    Export-JsonReport -Path (Join-Path $cons 'all-findings.json') -Data ([ordered]@{ schemaVersion = '2.0'; kind = 'all-findings'; organization = $Meta.Organization; runId = $Meta.RunId; generatedAt = $Meta.GeneratedAt; count = $sorted.Count; records = $sorted }) -Depth 5
    Export-CsvReport -Path (Join-Path $cons 'all-findings.csv') -Records $sorted -Columns $script:FindingColumns2
    Export-CsvReport -Path (Join-Path $cons 'module-status.csv') -Records $mods -Columns $script:ModuleStatusColumns
    Export-CsvReport -Path (Join-Path $cons 'repository-status.csv') -Records $repoRecs -Columns $script:RepoStatusColumns
    Export-HtmlSummary -Path (Join-Path $cons 'security-audit-report.html') -Meta $Meta -RepoRecords $repoRecs -ModuleRecords $mods -Findings $sorted

    $org = [ordered]@{
        schemaVersion = '2.0'; organization = $Meta.Organization; runId = $Meta.RunId; generatedAt = $Meta.GeneratedAt; profile = $Meta.Profile
        repositories = $repoRecs.Count; severity = (Get-SeverityCounts $sorted)
        repositoriesByStatus = @($repoRecs | Group-Object Status | ForEach-Object { [ordered]@{ status = $_.Name; count = $_.Count } })
        scannerStatusCounts = @($mods | Group-Object Status | ForEach-Object { [ordered]@{ status = $_.Name; count = $_.Count } })
        notice = 'not_installed, skipped, failed and timed_out scanners did not assess their repositories.'
    }
    Export-JsonReport -Path (Join-Path $RunDir 'organization-summary.json') -Data $org -Depth 6
    $orgRow = [pscustomobject][ordered]@{ Organization = $Meta.Organization; RunId = $Meta.RunId; GeneratedAt = $Meta.GeneratedAt; Profile = $Meta.Profile; Repositories = $repoRecs.Count; Findings = $org.severity.total; Critical = $org.severity.critical; High = $org.severity.high; Medium = $org.severity.medium; Low = $org.severity.low }
    Export-CsvReport -Path (Join-Path $RunDir 'organization-summary.csv') -Records @($orgRow) -Columns @('Organization', 'RunId', 'GeneratedAt', 'Profile', 'Repositories', 'Findings', 'Critical', 'High', 'Medium', 'Low')
    $meta = Join-Path $RunDir 'metadata'
    New-Item -ItemType Directory -Force -Path $meta | Out-Null
    Export-JsonReport -Path (Join-Path $meta 'run.json') -Data $Meta -Depth 6
}
