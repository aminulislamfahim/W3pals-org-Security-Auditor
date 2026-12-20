# Safe external process execution: argument arrays, timeouts, captured streams, sanitized environment.

$script:SensitiveEnvNames = @('GITHUB_TOKEN', 'GH_TOKEN', 'GITHUB_AUTH_TOKEN', 'SCM_TOKEN', 'GITHUB_PAT')

function Invoke-ScannerProcess {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string[]]$Arguments = @(),
        [string]$WorkingDirectory,
        [hashtable]$Environment = @{},
        [int]$TimeoutSeconds = 600
    )
    $result = [pscustomobject]@{ ExitCode = -1; StdOut = ''; StdErr = ''; TimedOut = $false; Seconds = 0.0; Error = $null }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $FilePath
    foreach ($a in $Arguments) { [void]$psi.ArgumentList.Add([string]$a) }
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.RedirectStandardInput = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    if ($WorkingDirectory) { $psi.WorkingDirectory = $WorkingDirectory }
    foreach ($n in $script:SensitiveEnvNames) { [void]$psi.Environment.Remove($n) }
    $psi.Environment['NO_COLOR'] = '1'
    $psi.Environment['CI'] = '1'
    foreach ($k in $Environment.Keys) { $psi.Environment[[string]$k] = [string]$Environment[$k] }

    $p = [System.Diagnostics.Process]::new()
    $p.StartInfo = $psi
    try {
        if (-not $p.Start()) { $result.Error = 'process did not start'; return $result }
        $p.StandardInput.Close()
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
            $result.TimedOut = $true
            try { $p.Kill($true) } catch { Write-Verbose "kill failed: $($_.Exception.Message)" }
            [void]$p.WaitForExit(5000)
        }
        try { $result.StdOut = $outTask.GetAwaiter().GetResult() } catch { $result.StdOut = '' }
        try { $result.StdErr = $errTask.GetAwaiter().GetResult() } catch { $result.StdErr = '' }
        if (-not $result.TimedOut) { $result.ExitCode = $p.ExitCode }
    }
    catch { $result.Error = $_.Exception.Message }
    finally { $p.Dispose(); $sw.Stop(); $result.Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 2) }
    $result
}

function Expand-ScannerArguments {
    <# Replaces {placeholders} in argument templates. Values are inserted as whole array elements, never re-parsed. #>
    param([string[]]$Template, [hashtable]$Values)
    foreach ($t in $Template) {
        $s = $t
        foreach ($k in $Values.Keys) { $s = $s.Replace("{$k}", [string]$Values[$k]) }
        $s
    }
}

function Remove-DirectorySafe {
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return }
    try {
        Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
            try { $_.Attributes = 'Normal' } catch { Write-Verbose "attr reset failed: $($_.FullName)" }
        }
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
    }
    catch { Write-Verbose "cleanup of $Path incomplete: $($_.Exception.Message)" }
}
