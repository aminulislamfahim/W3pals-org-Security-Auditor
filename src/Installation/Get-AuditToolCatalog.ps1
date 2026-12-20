# Tool catalog: registry + licence record + local availability, independent of the audit engine.

function Get-AuditToolCatalog {
    param([switch]$SkipVersionCheck)
    $reg = Get-ScannerRegistry
    foreach ($s in $reg) {
        $lic = if ($s.licenseRef -ne 'builtin') { Get-ToolLicense -ToolId $s.licenseRef } else { $null }
        $av = if ($SkipVersionCheck) { $null } else { Test-ScannerAvailability -Scanner $s }
        [pscustomobject]@{
            Id = $s.id; Name = $s.name; Category = $s.category; Builtin = [bool]$s.builtin
            Installed = $(if ($av) { $av.Available } else { $null }); Version = $(if ($av) { $av.Version } else { $null }); Path = $(if ($av) { $av.Path } else { $null })
            Reason = $(if ($av) { $av.Reason } else { '' })
            License = $(if ($lic) { $lic.licenseName } else { 'project code (MIT)' })
            LicenseVerified = $(if ($lic) { $lic.verification.date } else { $null })
            Network = $s.network; Integration = $s.integrationStatus
            Installers = @($s.installers.PSObject.Properties | ForEach-Object { $_.Name })
        }
    }
}

function Get-InstalledToolVersions {
    Get-AuditToolCatalog | Select-Object Id, Category, Installed, Version, Path
}

function Show-AuditToolCatalog {
    param($Catalog)
    Write-Host ('{0,-18} {1,-15} {2,-10} {3,-14} {4}' -f 'Scanner', 'Category', 'Installed', 'Version', 'Licence') -ForegroundColor White
    foreach ($t in $Catalog) {
        $mark = if ($t.Installed) { 'yes' } else { 'no' }
        $color = if ($t.Installed) { 'Green' } else { 'Yellow' }
        Write-Host ('{0,-18} {1,-15} {2,-10} {3,-14} {4}' -f $t.Id, $t.Category, $mark, $t.Version, $t.License) -ForegroundColor $color
    }
}
