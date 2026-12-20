# Technology detector: Containers. Evidence rules are defined in config/technology-mapping.json.
function Detect-Containers {
    param([Parameter(Mandatory)]$Run)
    Get-MappingEvidence -Run $Run -TechIds @('docker','kubernetes','helm')
}
