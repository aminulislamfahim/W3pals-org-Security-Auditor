# Technology detector: Rust. Evidence rules are defined in config/technology-mapping.json.
function Detect-Rust {
    param([Parameter(Mandatory)]$Run)
    Get-MappingEvidence -Run $Run -TechIds @('rust')
}
