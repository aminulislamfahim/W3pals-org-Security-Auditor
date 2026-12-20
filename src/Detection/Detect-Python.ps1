# Technology detector: Python. Evidence rules are defined in config/technology-mapping.json.
function Detect-Python {
    param([Parameter(Mandatory)]$Run)
    Get-MappingEvidence -Run $Run -TechIds @('python','django','flask','fastapi')
}
