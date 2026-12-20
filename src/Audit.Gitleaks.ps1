# Audit.Gitleaks.ps1 - secret scan of the full git history (every branch, tag and PR ref in the mirror).
# Requires Common.ps1.
#
# Secrets are REDACTED in reports by default (gitleaks --redact). Use -ShowSecrets to keep raw values.

function Get-GitleaksLink {
    param($Repo, $Finding)
    if (-not $Finding.Commit -or -not $Finding.File) { return '' }
    $encoded = (($Finding.File -split '/') | ForEach-Object { [System.Uri]::EscapeDataString($_) }) -join '/'
    $line = if ($Finding.StartLine) { "#L$($Finding.StartLine)" } else { '' }
    "$($Repo.Url)/blob/$($Finding.Commit)/$encoded$line"
}

function Invoke-GitleaksAudit {
    <# Returns: @{ Status = ok|error; Records; Note; RawReport } #>
    param($Ctx)

    if (-not (Test-Path -LiteralPath $Ctx.ReportDir)) { New-Item -ItemType Directory -Force -Path $Ctx.ReportDir | Out-Null }
    $report = Join-Path $Ctx.ReportDir 'gitleaks.json'
    if (Test-Path -LiteralPath $report) { Remove-Item -LiteralPath $report -Force }

    $common = @('--report-format', 'json', '--report-path', $report, '--no-banner', '--exit-code', '2', '--log-level', 'error')
    if (-not $Ctx.Options.ShowSecrets) { $common += '--redact' }
    if ($Ctx.Options.GitleaksConfig) { $common += @('--config', $Ctx.Options.GitleaksConfig) }

    # gitleaks >= 8.19 has the `git` subcommand; older builds only have `detect`.
    $r = Invoke-Native -File 'gitleaks' -Arguments (@('git', $Ctx.MirrorPath) + $common)
    if (($r.ExitCode -notin @(0, 2)) -and ($r.StdErr -match 'unknown command' -or $r.StdOut -match 'unknown command')) {
        Write-Info 'Older gitleaks detected; using `detect`.'
        $r = Invoke-Native -File 'gitleaks' -Arguments (@('detect', '--source', $Ctx.MirrorPath) + $common)
    }
    if ($r.ExitCode -notin @(0, 2)) {
        $msg = ($r.StdErr + ' ' + $r.StdOut).Trim() -replace '\s+', ' '
        if ($msg.Length -gt 300) { $msg = $msg.Substring(0, 300) }
        return [pscustomobject]@{ Status = 'error'; Records = @(); Note = "gitleaks exit code $($r.ExitCode): $msg"; RawReport = '' }
    }

    $findings = @()
    if (Test-Path -LiteralPath $report) {
        $text = [System.IO.File]::ReadAllText($report)
        if ($text.Trim()) {
            try { $findings = @($text | ConvertFrom-Json -ErrorAction Stop) }
            catch { return [pscustomobject]@{ Status = 'error'; Records = @(); Note = 'Could not parse the gitleaks JSON report.'; RawReport = 'gitleaks.json' } }
        }
    }
    else {
        # Some gitleaks versions skip the file when nothing is found; keep a valid empty report on disk.
        [System.IO.File]::WriteAllText($report, '[]', [System.Text.UTF8Encoding]::new($false))
    }

    $records = foreach ($f in $findings) {
        $msg = "$($f.Message)".Split("`n")[0].Trim()
        if ($msg.Length -gt 200) { $msg = $msg.Substring(0, 200) }
        [pscustomobject][ordered]@{
            Repository  = $Ctx.Repo.FullName
            Archived    = $Ctx.Repo.Archived
            RuleID      = $f.RuleID
            Description = $f.Description
            File        = $f.File
            StartLine   = $f.StartLine
            EndLine     = $f.EndLine
            Commit      = $f.Commit
            Author      = $f.Author
            Email       = $f.Email
            Date        = $f.Date
            CommitMsg   = $msg
            Entropy     = $f.Entropy
            Fingerprint = $f.Fingerprint
            Tags        = (@($f.Tags) -join ', ')
            Match       = $f.Match
            Secret      = $f.Secret
            Redacted    = (-not $Ctx.Options.ShowSecrets)
            Link        = (Get-GitleaksLink -Repo $Ctx.Repo -Finding $f)
        }
    }
    [pscustomobject]@{ Status = 'ok'; Records = @($records); Note = ''; RawReport = 'gitleaks.json' }
}
