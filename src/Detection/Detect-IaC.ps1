# Technology detector: IaC. Evidence rules are defined in config/technology-mapping.json.
function Detect-IaC {
    param([Parameter(Mandatory)]$Run)
    Get-MappingEvidence -Run $Run -TechIds @('terraform','cloudformation','iac')
}
