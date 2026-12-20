# Technology detector: JavaScript. Evidence rules are defined in config/technology-mapping.json.
function Detect-JavaScript {
    param([Parameter(Mandatory)]$Run)
    Get-MappingEvidence -Run $Run -TechIds @('javascript','nextjs','react','vue','angular')
}
