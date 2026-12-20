# Report.ps1 - combined CSV / JSON exports, summary, run manifest and a self-contained HTML overview.
# Requires Common.ps1.

$script:ReportSchemaVersion = '1.0'

$script:PnpmColumns = @('Repository', 'Branch', 'Archived', 'SubPath', 'LockSource', 'Severity', 'Package', 'InstalledVersions', 'Title', 'CVEs', 'GHSA', 'CWEs', 'CVSS_Score', 'CVSS_Vector', 'VulnerableVersions', 'PatchedVersions', 'OverrideHint', 'DependencyPaths', 'Recommendation', 'AdvisoryURL', 'RawReport')
$script:GitleaksColumns = @('Repository', 'Archived', 'RuleID', 'Description', 'File', 'StartLine', 'EndLine', 'Commit', 'Author', 'Email', 'Date', 'CommitMsg', 'Entropy', 'Fingerprint', 'Tags', 'Match', 'Secret', 'Redacted', 'Link')
$script:FindingColumns = @('Repository', 'Branch', 'Archived', 'Audit', 'SubPath', 'CheckId', 'Severity', 'Title', 'Detail', 'File', 'Recommendation')
$script:SummaryColumns = @('Repository', 'Visibility', 'Archived', 'Language', 'Branch', 'AuditsRequested', 'Pnpm_Status', 'Pnpm_Total', 'Pnpm_Critical', 'Pnpm_High', 'Pnpm_Moderate', 'Pnpm_Low', 'Gitleaks_Status', 'Gitleaks_Findings', 'NodeJs_Status', 'NodeJs_Findings', 'NodeJs_HighOrAbove', 'NextJs_Status', 'NextJs_Version', 'NextJs_Findings', 'NextJs_HighOrAbove', 'Seconds', 'Notes')

function Protect-CsvCell {
    <# Neutralises spreadsheet formula injection (=, +, -, @ at the start of a text cell). #>
    param($Value)
    if ($Value -is [string] -and $Value -match '^[=+\-@\t\r]') { return "'" + $Value }
    $Value
}

function Export-CsvSafe {
    param([string]$Path, $Records, [string[]]$Columns)
    $recs = @($Records)
    if ($recs.Count -eq 0) {
        [System.IO.File]::WriteAllText($Path, (($Columns | ForEach-Object { '"' + $_ + '"' }) -join ',') + "`r`n", [System.Text.UTF8Encoding]::new($true))
        return
    }
    $safe = foreach ($r in $recs) {
        $o = [ordered]@{}
        foreach ($c in $Columns) { $o[$c] = Protect-CsvCell $r.$c }
        [pscustomobject]$o
    }
    $safe | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding utf8BOM
}

function Export-CombinedJson {
    <# Wrapper format shared by every combined JSON file; see docs/schemas/*.schema.json. #>
    param([string]$Path, [string]$Kind, $Manifest, $Records)
    $recs = @($Records)
    $doc = [ordered]@{
        schemaVersion = $script:ReportSchemaVersion
        kind          = $Kind
        generatedAt   = $Manifest.finishedAt
        organization  = $Manifest.organization
        runId         = $Manifest.runId
        count         = $recs.Count
        records       = $recs
    }
    Write-JsonFile -Path $Path -Data $doc -Depth 8
}

function Get-RepoSummaryRecord {
    param($Result)
    $s = $Result.Status
    $count = { param($rows, $sev) @($rows | Where-Object { $_.Severity -eq $sev }).Count }
    $hi = { param($rows) @($rows | Where-Object { $_.Severity -in 'critical', 'high' }).Count }
    $nodeRows = @($Result.Findings | Where-Object { $_.Audit -eq 'nodejs' })
    $nextRows = @($Result.Findings | Where-Object { $_.Audit -eq 'nextjs' })
    $st = { param($name) if ($Result.Audits -contains $name) { $s[$name] } else { 'not-requested' } }
    [pscustomobject][ordered]@{
        Repository         = $Result.Repo.FullName
        Visibility         = $Result.Repo.Visibility
        Archived           = $Result.Repo.Archived
        Language           = $Result.Repo.Language
        Branch             = $Result.Repo.Branch
        AuditsRequested    = ($Result.Audits -join ';')
        Pnpm_Status        = (& $st 'pnpm')
        Pnpm_Total         = $Result.Pnpm.Count
        Pnpm_Critical      = (& $count $Result.Pnpm 'critical')
        Pnpm_High          = (& $count $Result.Pnpm 'high')
        Pnpm_Moderate      = (& $count $Result.Pnpm 'moderate')
        Pnpm_Low           = (& $count $Result.Pnpm 'low')
        Gitleaks_Status    = (& $st 'gitleaks')
        Gitleaks_Findings  = $Result.Secrets.Count
        NodeJs_Status      = (& $st 'nodejs')
        NodeJs_Findings    = $nodeRows.Count
        NodeJs_HighOrAbove = (& $hi $nodeRows)
        NextJs_Status      = (& $st 'nextjs')
        NextJs_Version     = $Result.NextVersion
        NextJs_Findings    = $nextRows.Count
        NextJs_HighOrAbove = (& $hi $nextRows)
        Seconds            = [math]::Round($Result.Seconds, 1)
        Notes              = (@($Result.Notes) -join ' ')
    }
}

function Export-CombinedReports {
    param([string]$RunDir, $Results, $Manifest)

    $pnpm = @($Results | ForEach-Object { $_.Pnpm } | Where-Object { $_ } |
            Sort-Object @{ e = { Get-SeverityRank $_.Severity } }, Repository, Package)
    $secrets = @($Results | ForEach-Object { $_.Secrets } | Where-Object { $_ } | Sort-Object Repository, RuleID, File)
    $findings = @($Results | ForEach-Object { $_.Findings } | Where-Object { $_ } |
            Sort-Object @{ e = { Get-SeverityRank $_.Severity } }, Repository, Audit, CheckId)
    $summary = @($Results | ForEach-Object { Get-RepoSummaryRecord -Result $_ })

    Export-CsvSafe -Path (Join-Path $RunDir 'combined-pnpm-audit.csv') -Records $pnpm -Columns $script:PnpmColumns
    Export-CombinedJson -Path (Join-Path $RunDir 'combined-pnpm-audit.json') -Kind 'pnpm-audit' -Manifest $Manifest -Records $pnpm

    Export-CsvSafe -Path (Join-Path $RunDir 'combined-gitleaks-report.csv') -Records $secrets -Columns $script:GitleaksColumns
    Export-CombinedJson -Path (Join-Path $RunDir 'combined-gitleaks-report.json') -Kind 'gitleaks' -Manifest $Manifest -Records $secrets

    Export-CsvSafe -Path (Join-Path $RunDir 'combined-config-findings.csv') -Records $findings -Columns $script:FindingColumns
    Export-CombinedJson -Path (Join-Path $RunDir 'combined-config-findings.json') -Kind 'config-findings' -Manifest $Manifest -Records $findings

    Export-CsvSafe -Path (Join-Path $RunDir 'org-audit-summary.csv') -Records $summary -Columns $script:SummaryColumns
    Export-CombinedJson -Path (Join-Path $RunDir 'org-audit-summary.json') -Kind 'summary' -Manifest $Manifest -Records $summary

    Write-JsonFile -Path (Join-Path $RunDir 'run-manifest.json') -Data $Manifest -Depth 8
    Export-HtmlReport -Path (Join-Path $RunDir 'report.html') -Manifest $Manifest -Summary $summary -Pnpm $pnpm -Secrets $secrets -Findings $findings

    [pscustomobject]@{ Pnpm = $pnpm; Secrets = $secrets; Findings = $findings; Summary = $summary }
}

function Export-HtmlReport {
    param([string]$Path, $Manifest, $Summary, $Pnpm, $Secrets, $Findings)
    $e = { param($v) [System.Net.WebUtility]::HtmlEncode("$v") }
    $sevClass = { param($s) switch ($s) { 'critical' { 'crit' } 'high' { 'high' } { $_ -in 'moderate', 'medium' } { 'med' } 'low' { 'low' } default { 'info' } } }

    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">')
    [void]$sb.AppendLine("<title>Org audit - $(& $e $Manifest.organization)</title>")
    [void]$sb.AppendLine('<style>body{font:14px/1.5 system-ui,sans-serif;margin:2rem;color:#1d1d1f}h1{font-size:22px}h2{font-size:17px;margin-top:2rem}table{border-collapse:collapse;width:100%;margin:.5rem 0}th,td{border:1px solid #d8d8dc;padding:4px 8px;text-align:left;vertical-align:top}th{background:#f4f4f6}.k{display:inline-block;margin:0 1rem 1rem 0;padding:.6rem 1rem;border:1px solid #d8d8dc;border-radius:8px}.k b{display:block;font-size:22px}.crit{background:#fcebeb}.high{background:#faeeda}.med{background:#fdf6d8}.low{background:#e6f1fb}.info{background:#efefef}code{font-size:12px}</style></head><body>')
    [void]$sb.AppendLine("<h1>Audit report: $(& $e $Manifest.organization)</h1>")
    [void]$sb.AppendLine("<p>Run <code>$(& $e $Manifest.runId)</code>, finished $(& $e $Manifest.finishedAt). Secrets are $(if ($Manifest.options.showSecrets) { '<b>NOT redacted</b>' } else { 'redacted' }).</p>")

    $kpi = [ordered]@{
        'Repositories audited' = $Summary.Count
        'pnpm advisories'      = $Pnpm.Count
        'critical / high'      = (@($Pnpm | Where-Object { $_.Severity -in 'critical', 'high' }).Count)
        'Secret findings'      = $Secrets.Count
        'Config findings'      = $Findings.Count
    }
    foreach ($k in $kpi.Keys) { [void]$sb.AppendLine("<div class=`"k`"><b>$($kpi[$k])</b>$(& $e $k)</div>") }

    [void]$sb.AppendLine('<h2>Per repository</h2><table><tr><th>Repository</th><th>Audits</th><th>pnpm (C/H/M/L)</th><th>Gitleaks</th><th>Node.js</th><th>Next.js</th><th>Notes</th></tr>')
    foreach ($r in $Summary) {
        $pn = if ($r.Pnpm_Status -eq 'not-requested') { '-' } else { "$($r.Pnpm_Critical)/$($r.Pnpm_High)/$($r.Pnpm_Moderate)/$($r.Pnpm_Low) <small>$(& $e $r.Pnpm_Status)</small>" }
        $gl = if ($r.Gitleaks_Status -eq 'not-requested') { '-' } else { "$($r.Gitleaks_Findings) <small>$(& $e $r.Gitleaks_Status)</small>" }
        $nj = if ($r.NodeJs_Status -eq 'not-requested') { '-' } else { "$($r.NodeJs_Findings) <small>$(& $e $r.NodeJs_Status)</small>" }
        $nx = if ($r.NextJs_Status -eq 'not-requested') { '-' } else { "$($r.NextJs_Findings) <small>$(& $e $r.NextJs_Status) $(& $e $r.NextJs_Version)</small>" }
        [void]$sb.AppendLine("<tr><td>$(& $e $r.Repository)$(if ($r.Archived) { ' <small>(archived)</small>' })</td><td>$(& $e $r.AuditsRequested)</td><td>$pn</td><td>$gl</td><td>$nj</td><td>$nx</td><td>$(& $e $r.Notes)</td></tr>")
    }
    [void]$sb.AppendLine('</table>')

    $top = @($Pnpm | Where-Object { $_.Severity -in 'critical', 'high' } | Select-Object -First 50)
    if ($top.Count) {
        [void]$sb.AppendLine('<h2>Critical and high pnpm advisories (first 50)</h2><table><tr><th>Severity</th><th>Repository</th><th>Package</th><th>Title</th><th>GHSA / CVE</th><th>Patched</th></tr>')
        foreach ($a in $top) {
            [void]$sb.AppendLine("<tr class=`"$(& $sevClass $a.Severity)`"><td>$(& $e $a.Severity)</td><td>$(& $e $a.Repository) <small>$(& $e $a.SubPath)</small></td><td>$(& $e $a.Package) <small>$(& $e $a.InstalledVersions)</small></td><td>$(& $e $a.Title)</td><td>$(& $e $a.GHSA) $(& $e $a.CVEs)</td><td>$(& $e $a.PatchedVersions)</td></tr>")
        }
        [void]$sb.AppendLine('</table>')
    }

    $cfgTop = @($Findings | Where-Object { $_.Severity -in 'critical', 'high', 'medium' } | Select-Object -First 50)
    if ($cfgTop.Count) {
        [void]$sb.AppendLine('<h2>Node.js / Next.js findings, medium and above (first 50)</h2><table><tr><th>Severity</th><th>Repository</th><th>Check</th><th>Title</th><th>Detail</th></tr>')
        foreach ($f in $cfgTop) {
            [void]$sb.AppendLine("<tr class=`"$(& $sevClass $f.Severity)`"><td>$(& $e $f.Severity)</td><td>$(& $e $f.Repository) <small>$(& $e $f.SubPath)</small></td><td>$(& $e $f.CheckId)</td><td>$(& $e $f.Title)</td><td>$(& $e $f.Detail)</td></tr>")
        }
        [void]$sb.AppendLine('</table>')
    }

    if ($Secrets.Count) {
        [void]$sb.AppendLine('<h2>Secret findings by rule</h2><table><tr><th>Rule</th><th>Findings</th></tr>')
        foreach ($g in ($Secrets | Group-Object RuleID | Sort-Object Count -Descending)) {
            [void]$sb.AppendLine("<tr><td>$(& $e $g.Name)</td><td>$($g.Count)</td></tr>")
        }
        [void]$sb.AppendLine('</table><p>Every finding, with commit links, is in <code>combined-gitleaks-report.csv/json</code>. Treat any real secret as compromised: rotate it, then clean history if required.</p>')
    }
    [void]$sb.AppendLine('</body></html>')
    [System.IO.File]::WriteAllText($Path, $sb.ToString(), [System.Text.UTF8Encoding]::new($false))
}
