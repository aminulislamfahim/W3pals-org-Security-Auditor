# Technology detector: Java. Evidence rules are defined in config/technology-mapping.json.
function Detect-Java {
    param([Parameter(Mandatory)]$Run)
    Get-MappingEvidence -Run $Run -TechIds @('java','spring')
}
