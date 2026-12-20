# Loads every module in dependency order. Dot-source this from the entry scripts and from tests:
#   . (Join-Path $PSScriptRoot '../src/Load.ps1')
# The classic modules (Common, GitHub, Extract, Audit.*) are shared with Invoke-OrgAudit.ps1.
$src = $PSScriptRoot
foreach ($f in @('Common', 'GitHub', 'Extract', 'Audit.Pnpm', 'Audit.NodeJs', 'Audit.NextJs')) { . (Join-Path $src "$f.ps1") }
foreach ($f in @('Config', 'Process', 'Technology', 'Selection', 'Scanner', 'Engine')) { . (Join-Path $src "Core/$f.ps1") }
foreach ($f in @('Normalize', 'Export')) { . (Join-Path $src "Reporting/$f.ps1") }
foreach ($f in Get-ChildItem -LiteralPath (Join-Path $src 'Detection') -Filter 'Detect-*.ps1' | Sort-Object Name) { . $f.FullName }
foreach ($f in Get-ChildItem -LiteralPath (Join-Path $src 'Auditors') -Recurse -Filter 'Parsers.*.ps1' | Sort-Object FullName) { . $f.FullName }
foreach ($f in Get-ChildItem -LiteralPath (Join-Path $src 'Installation') -Filter '*.ps1' | Sort-Object Name) { . $f.FullName }
