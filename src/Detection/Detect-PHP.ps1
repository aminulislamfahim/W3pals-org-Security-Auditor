# Technology detector: PHP. Evidence rules are defined in config/technology-mapping.json.
function Detect-PHP {
    param([Parameter(Mandatory)]$Run)
    Get-MappingEvidence -Run $Run -TechIds @('php','laravel','symfony')
}
