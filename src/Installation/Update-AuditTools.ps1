function Update-AuditTools {
    <# Upgrades installed scanners using the same installers as Install-AuditTools (confirmation required). #>
    param([string[]]$Id, [string[]]$Category, [switch]$All, [switch]$Yes)
    $catalog = @(Get-AuditToolCatalog | Where-Object { $_.Installed -and -not $_.Builtin })
    $ids = @()
    if ($All -or (-not $Id -and -not $Category)) { $ids = @($catalog | ForEach-Object { $_.Id }) }
    if ($Category) { $ids += @($catalog | Where-Object { $_.Category -in $Category } | ForEach-Object { $_.Id }) }
    if ($Id) { $ids += $Id }
    $ids = @($ids | Sort-Object -Unique)
    if ($ids.Count -eq 0) { Write-Info 'No installed scanners to update.'; return @() }
    Install-AuditTools -Id $ids -Upgrade -Yes:$Yes
}
