# Fix-OptionalScannerProperties.ps1
# Run from the repository root:
#   .\scripts\Fix-OptionalScannerProperties.ps1

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$configPath = Join-Path $root 'src/Core/Config.ps1'

if (-not (Test-Path -LiteralPath $configPath -PathType Leaf)) {
    throw "Required file not found: $configPath"
}

$backupPath = "$configPath.optional-properties.bak"
if (-not (Test-Path -LiteralPath $backupPath)) {
    Copy-Item -LiteralPath $configPath -Destination $backupPath
}

$config = Get-Content -LiteralPath $configPath -Raw -Encoding utf8

# The scanner registry intentionally omits optional properties for most tools.
# Read optional properties through PSObject.Properties to remain StrictMode-safe.
if ($config -notmatch 'function\s+Get-ScannerPropertyValue\b') {
    $helper = @'
function Get-ScannerPropertyValue {
    param(
        [Parameter(Mandatory)]$Scanner,
        [Parameter(Mandatory)][string]$Name,
        $DefaultValue = $null
    )

    $property = $Scanner.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return $DefaultValue
    }
    return $property.Value
}

'@
    $marker = '# ---------------------------------------------------------------- availability'
    if (-not $config.Contains($marker)) {
        throw "Could not find insertion marker in $configPath. No source files were changed."
    }
    $config = $config.Replace($marker, ($helper + $marker))
}

# These fields are optional in scanner-registry.json.
$config = $config.Replace(
    '$Scanner.requiresJava',
    "(Get-ScannerPropertyValue -Scanner `$Scanner -Name 'requiresJava' -DefaultValue `$false)"
)
$config = $config.Replace(
    '$Scanner.requiresMajorVersion',
    "(Get-ScannerPropertyValue -Scanner `$Scanner -Name 'requiresMajorVersion' -DefaultValue 0)"
)

Set-Content -LiteralPath $configPath -Value $config -Encoding utf8

Write-Host 'Optional scanner-property compatibility patch applied.' -ForegroundColor Green
Write-Host 'Backup saved as src\Core\Config.ps1.optional-properties.bak'
Write-Host 'Next run: .\scripts\Test-W3palsAuditor.ps1 -SkipPester'
Write-Host 'Then run: .\scripts\Install-W3palsAuditor.ps1 -CheckOnly'
