# Technology detector: TypeScript. Evidence rules are defined in config/technology-mapping.json.
function Detect-TypeScript {
    param([Parameter(Mandatory)]$Run)
    Get-MappingEvidence -Run $Run -TechIds @('typescript')
}
