# Licence policy checks. Run by scripts/Test-W3palsAuditor.ps1 and by the unit tests.

function Test-AuditToolLicenses {
    <# Returns result objects: ToolId, Result (pass|warn|fail), Message. #>
    param([int]$MaxAgeDays = 180)
    $excluded = Get-ExcludedToolIds
    $licenses = (Read-W3palsConfig 'tool-licenses').tools
    $registry = (Read-W3palsConfig 'scanner-registry').scanners
    $out = [System.Collections.Generic.List[object]]::new()
    $add = { param($id, $res, $msg) $out.Add([pscustomobject]@{ ToolId = $id; Result = $res; Message = $msg }) }

    foreach ($s in $registry) {
        if ($s.id -in $excluded) { & $add $s.id 'fail' 'scanner is listed in excluded-tools.json'; continue }
        if ($s.licenseRef -eq 'builtin') { & $add $s.id 'pass' 'built-in project code'; continue }
        $l = $licenses | Where-Object { $_.toolId -eq $s.licenseRef } | Select-Object -First 1
        if (-not $l) { & $add $s.id 'fail' "no licence record '$($s.licenseRef)'"; continue }
        if ($l.inclusionDecision -ne 'included') { & $add $s.id 'fail' 'licence record says not included'; continue }
        if ($l.paidServicesMandatory) { & $add $s.id 'fail' 'paid services are mandatory'; continue }
        if (-not $l.localExecutionSupported) { & $add $s.id 'fail' 'does not run locally'; continue }
        if (-not $l.licenseName -or -not $l.licenseUrl -or -not $l.url -or -not $l.repository) { & $add $s.id 'fail' 'incomplete licence record'; continue }
        $age = ((Get-Date) - [datetime]$l.verification.date).TotalDays
        if ($age -gt $MaxAgeDays) { & $add $s.id 'warn' "licence verified $([int]$age) days ago; re-verify"; continue }
        if ($l.licenseName -match 'AGPL|GPL-3|GPL-2') { & $add $s.id 'warn' "copyleft licence ($($l.licenseName)); fine for local use, review before redistributing the tool"; continue }
        & $add $s.id 'pass' "$($l.licenseName), verified $($l.verification.date) via $($l.verification.method)"
    }
    # Every excluded tool must stay out of the installers' reach.
    foreach ($id in $excluded) {
        if ($registry | Where-Object { $_.id -eq $id }) { & $add $id 'fail' 'excluded tool present in scanner registry' }
    }
    $out.ToArray()
}
