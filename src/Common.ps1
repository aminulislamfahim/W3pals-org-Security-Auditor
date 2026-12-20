# Common.ps1 - logging, prompts, tool detection, native-command wrapper, small utilities.
# Dot-sourced by Invoke-OrgAudit.ps1. No side effects on load.

#region Logging ---------------------------------------------------------------

function Write-Step { param([string]$Message) Write-Host "`n==> $Message" -ForegroundColor Cyan }
function Write-Info { param([string]$Message) Write-Host "    $Message" }
function Write-Ok   { param([string]$Message) Write-Host "    $Message" -ForegroundColor Green }
function Write-Warn { param([string]$Message) Write-Host "    ! $Message" -ForegroundColor Yellow }
function Write-Fail { param([string]$Message) Write-Host "    x $Message" -ForegroundColor Red }

#endregion

#region Native command wrapper -------------------------------------------------

function Invoke-Native {
    <#
    .SYNOPSIS
        Runs an external program and returns ExitCode, StdOut and StdErr without throwing.
    .NOTES
        Uses the call operator so Windows shims (pnpm.cmd, gh.exe, ...) resolve correctly.
        Arguments are passed as an array, never concatenated into a string.
    #>
    param(
        [Parameter(Mandatory)][string]$File,
        [string[]]$Arguments = @(),
        [string]$WorkingDirectory
    )
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    if ($WorkingDirectory) { Push-Location -LiteralPath $WorkingDirectory }
    try {
        $out  = & $File @Arguments 2>&1
        $code = $LASTEXITCODE
    }
    catch {
        return [pscustomobject]@{ ExitCode = 127; StdOut = ''; StdErr = $_.Exception.Message }
    }
    finally {
        if ($WorkingDirectory) { Pop-Location }
        $ErrorActionPreference = $prevPref
    }
    $stdout = ($out | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] }) -join "`n"
    $stderr = ($out | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { $_.ToString() }) -join "`n"
    [pscustomobject]@{ ExitCode = $code; StdOut = $stdout; StdErr = $stderr }
}

#endregion

#region Tool detection ---------------------------------------------------------

function Get-ToolStatus {
    <# Returns an ordered map: tool name -> @{ Found; Version } #>
    $versionArgs = @{
        gh       = @('--version')
        git      = @('--version')
        pnpm     = @('--version')
        gitleaks = @('version')
        node     = @('--version')
    }
    $status = [ordered]@{}
    foreach ($name in $versionArgs.Keys) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue | Select-Object -First 1
        $version = ''
        if ($cmd) {
            $r = Invoke-Native -File $name -Arguments $versionArgs[$name]
            if ($r.ExitCode -eq 0 -and $r.StdOut) { $version = ($r.StdOut -split "`n")[0].Trim() }
        }
        $status[$name] = [pscustomobject]@{ Name = $name; Found = [bool]$cmd; Version = $version }
    }
    $status
}

function Show-ToolStatus {
    param($Tools)
    foreach ($t in $Tools.Values) {
        if ($t.Found) { Write-Ok   ("{0,-9} {1}" -f $t.Name, $t.Version) }
        else          { Write-Warn ("{0,-9} not found" -f $t.Name) }
    }
}

function Test-GhAuth {
    $r = Invoke-Native -File 'gh' -Arguments @('auth', 'status')
    if ($r.ExitCode -ne 0) {
        throw "GitHub CLI is not authenticated. Run 'gh auth login' (scopes: repo, read:org) and try again."
    }
}

#endregion

#region Prompts ----------------------------------------------------------------

function Read-Text {
    param([string]$Prompt, [string]$Default)
    $suffix = if ($Default) { " [$Default]" } else { '' }
    $v = Read-Host "$Prompt$suffix"
    if ([string]::IsNullOrWhiteSpace($v)) { return $Default }
    $v.Trim()
}

function Read-YesNo {
    param([string]$Prompt, [bool]$Default = $true)
    $hint = if ($Default) { 'Y/n' } else { 'y/N' }
    while ($true) {
        $v = Read-Host "$Prompt [$hint]"
        if ([string]::IsNullOrWhiteSpace($v)) { return $Default }
        switch -Regex ($v.Trim()) {
            '^(y|yes)$' { return $true }
            '^(n|no)$'  { return $false }
        }
        Write-Warn 'Please answer y or n.'
    }
}

function Read-Menu {
    <# Shows a numbered menu and returns the chosen 1-based index. #>
    param([string]$Title, [string[]]$Options, [int]$Default = 1)
    Write-Host ""
    Write-Host $Title -ForegroundColor White
    for ($i = 0; $i -lt $Options.Count; $i++) {
        Write-Host ("  [{0}] {1}" -f ($i + 1), $Options[$i])
    }
    while ($true) {
        $v = Read-Host "Choose 1-$($Options.Count) [$Default]"
        if ([string]::IsNullOrWhiteSpace($v)) { return $Default }
        $n = 0
        if ([int]::TryParse($v.Trim(), [ref]$n) -and $n -ge 1 -and $n -le $Options.Count) { return $n }
        Write-Warn 'Invalid choice.'
    }
}

function ConvertTo-IndexList {
    <# "1,3,5-7" -> 1,3,5,6,7 (validated against Max). Returns $null if invalid. #>
    param([string]$Text, [int]$Max)
    $result = [System.Collections.Generic.SortedSet[int]]::new()
    foreach ($part in ($Text -split ',')) {
        $p = $part.Trim()
        if (-not $p) { continue }
        if ($p -match '^(\d+)-(\d+)$') {
            $a = [int]$Matches[1]; $b = [int]$Matches[2]
            if ($a -gt $b -or $a -lt 1 -or $b -gt $Max) { return $null }
            for ($n = $a; $n -le $b; $n++) { [void]$result.Add($n) }
        }
        elseif ($p -match '^\d+$') {
            $n = [int]$p
            if ($n -lt 1 -or $n -gt $Max) { return $null }
            [void]$result.Add($n)
        }
        else { return $null }
    }
    if ($result.Count -eq 0) { return $null }
    @($result)
}

#endregion

#region Small utilities --------------------------------------------------------

function Test-SafeName {
    <# GitHub org/user and repo names only; blocks path tricks and shell metacharacters. #>
    param([string]$Name, [ValidateSet('Owner', 'Repo')][string]$Kind = 'Repo')
    if ($Kind -eq 'Owner') { return [bool]($Name -match '^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$') }
    [bool]($Name -match '^[A-Za-z0-9._-]{1,100}$') -and $Name -notmatch '^\.{1,2}$'
}

function Get-SeverityRank {
    param([string]$Severity)
    switch ($Severity) {
        'critical' { 1 } 'high' { 2 } 'moderate' { 3 } 'medium' { 3 } 'low' { 4 } 'info' { 5 } default { 6 }
    }
}

function ConvertTo-FindingSeverity {
    <# Normalises npm advisory severity names to the toolkit's critical/high/medium/low/info scale. #>
    param([string]$Severity)
    switch ($Severity) {
        'moderate' { 'medium' }
        { $_ -in 'critical', 'high', 'medium', 'low', 'info' } { $_ }
        default { 'info' }
    }
}

function Join-Limited {
    <# Joins values with a separator, capping the item count so CSV cells stay readable. #>
    param($Values, [string]$Separator = ' | ', [int]$Max = 25)
    $arr = @($Values | Where-Object { $null -ne $_ -and "$_" -ne '' })
    if ($arr.Count -le $Max) { return ($arr -join $Separator) }
    (($arr | Select-Object -First $Max) -join $Separator) + "$Separator(+$($arr.Count - $Max) more)"
}

function Write-JsonFile {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Data, [int]$Depth = 8)
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $json = ConvertTo-Json -InputObject $Data -Depth $Depth
    [System.IO.File]::WriteAllText($Path, $json, [System.Text.UTF8Encoding]::new($false))
}

function Get-RelativeDir {
    <# 'a/b/package.json' -> 'a/b' ; 'package.json' -> '' #>
    param([string]$Path)
    $i = $Path.LastIndexOf('/')
    if ($i -lt 0) { '' } else { $Path.Substring(0, $i) }
}

function Test-DirCovers {
    <# True when directory $Parent contains (or equals) $Child. '' is the repository root. #>
    param([string]$Parent, [string]$Child)
    ($Parent -eq '') -or ($Parent -eq $Child) -or $Child.StartsWith("$Parent/")
}

#endregion
