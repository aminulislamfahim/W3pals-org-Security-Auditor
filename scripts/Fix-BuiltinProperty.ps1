# Fix-BuiltinProperty.ps1
# Run from the repository root:
#   .\scripts\Fix-BuiltinProperty.ps1

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$targets = @(
    'src/Core/Config.ps1',
    'src/Installation/Get-AuditToolCatalog.ps1',
    'src/Installation/Install-AuditTools.ps1'
)

foreach ($relativePath in $targets) {
    $fullPath = Join-Path $root $relativePath
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw "Required file not found: $fullPath"
    }

    $backupPath = "$fullPath.bak"
    if (-not (Test-Path -LiteralPath $backupPath)) {
        Copy-Item -LiteralPath $fullPath -Destination $backupPath
    }
}

# Add a safe property reader to Config.ps1. The loader dot-sources this file
# before the catalog and installer modules.
$configPath = Join-Path $root 'src/Core/Config.ps1'
$config = Get-Content -LiteralPath $configPath -Raw -Encoding utf8

if ($config -notmatch 'function\s+Test-IsBuiltinScanner\b') {
    $helper = @'
function Test-IsBuiltinScanner {
    param([Parameter(Mandatory)]$Scanner)

    $property = $Scanner.PSObject.Properties['builtin']
    return ($null -ne $property -and [bool]$property.Value)
}

'@

    $marker = '# ---------------------------------------------------------------- availability'
    if (-not $config.Contains($marker)) {
        throw "Could not find insertion marker in $configPath. No source files were changed."
    }
    $config = $config.Replace($marker, ($helper + $marker))
}

# Replace direct reads with the safe helper.
$config = $config.Replace('$Scanner.builtin', '(Test-IsBuiltinScanner -Scanner $Scanner)')
Set-Content -LiteralPath $configPath -Value $config -Encoding utf8

$catalogPath = Join-Path $root 'src/Installation/Get-AuditToolCatalog.ps1'
$catalog = Get-Content -LiteralPath $catalogPath -Raw -Encoding utf8
$catalog = $catalog.Replace('[bool]$s.builtin', '(Test-IsBuiltinScanner -Scanner $s)')
Set-Content -LiteralPath $catalogPath -Value $catalog -Encoding utf8

$installerPath = Join-Path $root 'src/Installation/Install-AuditTools.ps1'
$installer = Get-Content -LiteralPath $installerPath -Raw -Encoding utf8
$installer = $installer.Replace('$Scanner.builtin', '(Test-IsBuiltinScanner -Scanner $Scanner)')
Set-Content -LiteralPath $installerPath -Value $installer -Encoding utf8

Write-Host 'Builtin-property compatibility patch applied.' -ForegroundColor Green
Write-Host 'Backups were saved beside the original files as .bak files.'
Write-Host 'Next run: .\scripts\Test-W3palsAuditor.ps1 -SkipPester'
Write-Host 'Then run: .\scripts\Install-W3palsAuditor.ps1 -CheckOnly'
