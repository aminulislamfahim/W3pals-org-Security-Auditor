# Technology detector: Ruby. Evidence rules are defined in config/technology-mapping.json.
function Detect-Ruby {
    param([Parameter(Mandatory)]$Run)
    Get-MappingEvidence -Run $Run -TechIds @('ruby','rails')
}
