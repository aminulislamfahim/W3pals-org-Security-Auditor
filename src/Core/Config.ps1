# Configuration, scanner registry and licence gate.
# Dot-sourced by the entry scripts after Initialize-W3palsAuditor is called.

function Initialize-W3palsAuditor {
    param([Parameter(Mandatory)][string]$Root)
    $script:W3palsRoot = (Resolve-Path -LiteralPath $Root).Path
    $script:W3palsConfigCache = @{}
    $script:ExtraToolDirs = $null    
    $script:W3palsRefused = [System.Collections.Generic.List[object]]::new()
}
# ---------------------------------------------------------------- availability
function Get-ExtraToolDirs {
    <# Folders where pip/go/cargo/gem put programs. They are often NOT on PATH, so a tool that was installed
       successfully would otherwise be reported as "not installed". Cached for the session. #>
    if ($script:ExtraToolDirs) { return $script:ExtraToolDirs }
    $dirs = [System.Collections.Generic.List[string]]::new()
    $home_ = [Environment]::GetFolderPath('UserProfile')
    foreach ($d in @((Join-Path $home_ 'go/bin'), (Join-Path $home_ '.cargo/bin'), (Join-Path $home_ '.local/bin'), $env:GOBIN)) { if ($d) { $dirs.Add($d) } }
    foreach ($py in @('python', 'python3')) {
        $c = Get-Command $py -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $c) { continue }
        try {
            $base = (& $c.Source -m site --user-base 2>$null | Select-Object -First 1)
            if ($base) { $dirs.Add((Join-Path $base 'bin')); $dirs.Add((Join-Path $base 'Scripts')) }
            if ($IsWindows -and $env:APPDATA) { foreach ($d in Get-ChildItem -LiteralPath (Join-Path $env:APPDATA 'Python') -Directory -ErrorAction SilentlyContinue) { $dirs.Add((Join-Path $d.FullName 'Scripts')) } }
        } catch { }
        break
    }
    $script:ExtraToolDirs = @($dirs | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Container) } | Select-Object -Unique)
    $script:ExtraToolDirs
}

function Get-W3palsRoot { $script:W3palsRoot }

function Read-W3palsConfig {
    param([Parameter(Mandatory)][string]$Name)
    if ($script:W3palsConfigCache.ContainsKey($Name)) { return $script:W3palsConfigCache[$Name] }
    $path = Join-Path $script:W3palsRoot "config/$Name.json"
    if (-not (Test-Path -LiteralPath $path)) { throw "Missing config file: $path" }
    $obj = Get-Content -LiteralPath $path -Raw -Encoding utf8 | ConvertFrom-Json -Depth 30
    $script:W3palsConfigCache[$Name] = $obj
    $obj
}

function Expand-W3palsPath {
    param([Parameter(Mandatory)][string]$Path)
    if ($Path -eq '~' -or $Path.StartsWith('~/') -or $Path.StartsWith('~\')) {
        $Path = Join-Path $HOME $Path.Substring(1).TrimStart('/', '\')
    }
    [System.IO.Path]::GetFullPath($Path)
}

function Get-W3palsSettings { Read-W3palsConfig 'settings' }

function Get-ToolsDir {
    $dir = Expand-W3palsPath (Get-W3palsSettings).paths.toolsDir
    $dir
}

function Get-ExcludedToolIds {
    @((Read-W3palsConfig 'excluded-tools').excluded | ForEach-Object { $_.id })
}

function Get-ToolLicense {
    param([string]$ToolId)
    (Read-W3palsConfig 'tool-licenses').tools | Where-Object { $_.toolId -eq $ToolId } | Select-Object -First 1
}

function Get-ScannerRegistry {
    <#
    .SYNOPSIS
        Returns scanners that pass the licence gate. Refused entries are recorded in Get-RefusedScanners.
    #>
    $script:W3palsRefused.Clear()
    $excluded = Get-ExcludedToolIds
    $out = [System.Collections.Generic.List[object]]::new()
    foreach ($s in (Read-W3palsConfig 'scanner-registry').scanners) {
        if ($s.id -in $excluded) { $script:W3palsRefused.Add([pscustomobject]@{ Id = $s.id; Reason = 'listed in excluded-tools.json' }); continue }
        if ($s.licenseRef -ne 'builtin') {
            $lic = Get-ToolLicense -ToolId $s.licenseRef
            if (-not $lic) { $script:W3palsRefused.Add([pscustomobject]@{ Id = $s.id; Reason = "no licence record for '$($s.licenseRef)'" }); continue }
            if ($lic.inclusionDecision -ne 'included' -or $lic.paidServicesMandatory -or -not $lic.localExecutionSupported) {
                $script:W3palsRefused.Add([pscustomobject]@{ Id = $s.id; Reason = 'licence record does not allow inclusion' }); continue
            }
        }
        $out.Add($s)
    }
    $out.ToArray()
}

function Get-RefusedScanners { $script:W3palsRefused.ToArray() }

function Get-AuditProfile {
    param([Parameter(Mandatory)][string]$Id)
    $p = (Read-W3palsConfig 'audit-profiles').profiles | Where-Object { $_.id -eq $Id } | Select-Object -First 1
    if (-not $p) { throw "Unknown audit profile '$Id'." }
    $p
}

function Get-AuditProfiles { @((Read-W3palsConfig 'audit-profiles').profiles) }

# ---------------------------------------------------------------- availability
function Resolve-ToolExecutable {
    param($Scanner)
    if ($Scanner.builtin) { return 'builtin' }
    $tools = Get-ToolsDir
    $isWin = $IsWindows -or $PSVersionTable.PSEdition -eq 'Desktop'
        if ($Scanner.toolDirExecutable) {
        $p = Join-Path $tools $Scanner.toolDirExecutable
        foreach ($c in @($p, "$p.cmd", "$p.exe")) { if (Test-Path -LiteralPath $c -PathType Leaf) { return $c } }
    }
    $names = @($Scanner.executable)
    if ($isWin) { $names = @("$($Scanner.executable).exe", "$($Scanner.executable).cmd", $Scanner.executable) }
    foreach ($n in $names) {
        $cmd = Get-Command $n -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($cmd) { return $cmd.Source }
    }
    foreach ($n in $names) {
        $c = Join-Path (Join-Path $tools 'bin') $n
        if (Test-Path -LiteralPath $c -PathType Leaf) { return $c }
    foreach ($dir in @(Get-ExtraToolDirs)) {
        foreach ($n in $names) {
            $c = Join-Path $dir $n
            if (Test-Path -LiteralPath $c -PathType Leaf) { return $c }
        }
    }
    $null
}

function Test-ScannerAvailability {
    param([Parameter(Mandatory)]$Scanner)
    $r = [pscustomobject]@{ Id = $Scanner.id; Available = $false; Path = $null; Version = $null; Reason = '' }
    if ($Scanner.builtin) { $r.Available = $true; $r.Version = 'builtin'; $r.Path = 'builtin'; return $r }
    if ($Scanner.requiresJava -and -not (Get-Command java -CommandType Application -ErrorAction SilentlyContinue)) {
        $r.Reason = 'Java runtime not found on PATH'; return $r
    }
    $path = Resolve-ToolExecutable -Scanner $Scanner
    if (-not $path) { $r.Reason = "executable '$($Scanner.executable)' not found"; return $r }
    $r.Path = $path
    $v = Invoke-ScannerProcess -FilePath $path -Arguments @($Scanner.versionArgs) -TimeoutSeconds 30
    $text = "$($v.StdOut)`n$($v.StdErr)"
    $m = [regex]::Match($text, '\d+\.\d+(\.\d+)?([-+.][0-9A-Za-z.]+)?')
    if ($v.TimedOut -or $v.Error -or (-not $m.Success)) {
        $r.Reason = "version check failed (exit $($v.ExitCode))"
        return $r
    }
    $r.Version = $m.Value
    if ($Scanner.requiresMajorVersion) {
        $major = [int]($m.Value.Split('.')[0])
        if ($major -ne [int]$Scanner.requiresMajorVersion) {
            $r.Reason = "requires major version $($Scanner.requiresMajorVersion), found $($m.Value)"
            return $r
        }
    }
    $r.Available = $true
    $r
}

function Get-ScannerAvailabilityMap {
    param($Scanners)
    $map = @{}
    foreach ($s in $Scanners) { $map[$s.id] = Test-ScannerAvailability -Scanner $s }
    $map
}
