# Technology detector: Go. Evidence rules are defined in config/technology-mapping.json.
function Detect-Go {
    param([Parameter(Mandatory)]$Run)
    Get-MappingEvidence -Run $Run -TechIds @('go')
}
