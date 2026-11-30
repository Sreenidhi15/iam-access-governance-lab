<#
.SYNOPSIS
    End-to-end demonstration of the identity governance lifecycle.

.DESCRIPTION
    Runs the full programme from a clean state so the whole thing can be seen
    in about thirty seconds:

      1. Build the directory from the HR feed, then apply the documented drift
      2. Run all ten control tests and report what they found
      3. Exercise joiner, mover and leaver workflows
      4. Open a quarterly access review campaign
      5. Simulate reviewer decisions, including a deliberate non-response
      6. Close the campaign and execute the revocations
      7. Re-run the control tests to show the delta
      8. Export the audit evidence pack and verify the hash chain

    Everything runs against the simulated provider by default, so no domain
    controller or tenant is required.

.PARAMETER Reset
    Rebuild the directory and clear prior campaigns and audit trail first.
    Use this to get a reproducible run.

.EXAMPLE
    .\Invoke-LabDemo.ps1 -Reset
#>
[CmdletBinding()]
param(
    [switch]$Reset,
    [string]$Operator = 'sramani'
)

$ErrorActionPreference = 'Stop'

$repoRoot = Resolve-Path (Join-Path $PSScriptRoot '..\..\..')
$modulePath = Join-Path $repoRoot 'src\powershell\IAMLab\IAMLab.psd1'

Import-Module $modulePath -Force

function Write-Step {
    param([string]$Text)
    Write-Host ''
    Write-Host ('=' * 78) -ForegroundColor DarkCyan
    Write-Host "  $Text" -ForegroundColor Cyan
    Write-Host ('=' * 78) -ForegroundColor DarkCyan
}

function Write-Note {
    param([string]$Text)
    Write-Host "  $Text" -ForegroundColor DarkGray
}

function Get-StableOffset {
    # Deterministic so the demo produces the same decisions on every run and the
    # committed evidence stays reproducible.
    param([string]$Seed, [int]$Modulus)
    $sum = 0
    foreach ($c in $Seed.ToCharArray()) { $sum += [int][char]$c }
    return ($sum % $Modulus)
}

# ---------------------------------------------------------------------------
Write-Step '1. Building the directory'

if ($Reset) {
    $config = Get-IamConfiguration
    foreach ($p in @($config.Paths.AuditTrail, $config.Paths.DirectoryState)) {
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force }
    }
    if (Test-Path -LiteralPath $config.Paths.Campaigns) {
        Remove-Item -LiteralPath $config.Paths.Campaigns -Recurse -Force
    }
    Write-Note 'Cleared previous state, campaigns and audit trail.'
}

$build = Initialize-IamDirectory -Force
Write-Host "  Accounts provisioned : $($build.AccountCount)"
Write-Host "  From HR feed         : $($build.BaselineOnly)"
Write-Host "  Reference date       : $($build.AsOfDate)"
Write-Note 'The baseline is what the directory would look like if every control had always worked.'
Write-Note 'The drift overlay then injects fifteen documented deviations on top of it.'

# ---------------------------------------------------------------------------
Write-Step '2. Running the control test suite (before remediation)'

$before = Invoke-IamControlTestSuite
$before.Results | Format-Table ControlTestId, Name, Status, FindingCount, CriticalCount -AutoSize

$criticalBefore = @($before.Findings | Where-Object { $_.Severity -eq 'Critical' })
Write-Host "  Critical findings: $($criticalBefore.Count)" -ForegroundColor Red
foreach ($f in $criticalBefore | Select-Object -First 8) {
    Write-Host ("    [{0}] {1}: {2}" -f $f.Severity, $f.SamAccountName, $f.Summary) -ForegroundColor Red
}

# ---------------------------------------------------------------------------
Write-Step '3. Lifecycle workflows'

Write-Host '  Joiner: provisioning E1083 (Nikhil Varma, Accounts Payable Clerk, starts 2026-04-06)'
$joiner = Invoke-IamJoiner -EmployeeId 'E1083' -PerformedBy $Operator
Write-Host "    Birthright entitlements granted: $($joiner.Granted -join ', ')"
Write-Note 'Birthright only. Anything else requires a request with an approval record.'

Write-Host ''
Write-Host '  Joiner: provisioning E1084 (Claire Dubois, contractor)'
$contractor = Invoke-IamJoiner -EmployeeId 'E1084' -PerformedBy $Operator
Write-Host "    Birthright entitlements granted: $($contractor.Granted.Count), account expiry enforced from the contract end date"
Write-Note 'The role catalog mandates a bounded lifetime for contractors; provisioning is refused without one.'

Write-Host ''
Write-Host '  Mover: Rachel Boateng moves from Accounts Receivable to Financial Accountant'
$mover = Invoke-IamMover -SamAccountName 'rboateng' -NewRoleId 'ROLE-FIN-ACCOUNTANT' -PerformedBy $Operator
Write-Host "    Revoked from previous role: $($mover.Revoked -join ', ')"
Write-Host "    Granted for new role      : $($mover.Granted -join ', ')"
Write-Note 'The revocation is the half that normally does not happen. That omission is what creates SoD conflicts.'

Write-Host ''
Write-Host '  Leaver: deprovisioning Gregory Hale, terminated 2025-11-14 and still enabled'
$leaver = Invoke-IamLeaver -SamAccountName 'ghale' -TerminationDate ([datetime]'2025-11-14') -Reason 'Resignation' -PerformedBy $Operator
Write-Host "    Entitlements revoked: $($leaver.Revoked.Count)"
Write-Note 'Entitlements are revoked before the account is disabled, while memberships are still enumerable.'

# ---------------------------------------------------------------------------
Write-Step '4. Opening the quarterly access review campaign'

$campaign = New-IamReviewCampaign -Name 'Q1 2026 User Access Review' -Scope All -OpenedBy $Operator
Write-Host "  Campaign        : $($campaign.CampaignId)"
Write-Host "  Lines to review : $($campaign.TotalItems)"
Write-Host "  Auto-certified  : $($campaign.AutoCertified)  (low risk birthright access)"
Write-Host "  Awaiting review : $($campaign.Pending)"
Write-Host "  Risk flagged    : $($campaign.Flagged)" -ForegroundColor Yellow
Write-Host "  Reviewers       : $($campaign.Reviewers.Count)"
Write-Note 'Flagged lines carry SoD, privilege, dormancy or excess-access context so reviewers do not rubber-stamp.'

# ---------------------------------------------------------------------------
Write-Step '5. Simulating reviewer decisions'

$camp = Get-IamCampaign -CampaignId $campaign.CampaignId
$pending = @($camp.items | Where-Object { $_.status -eq 'Pending' })

$approved = 0; $revoked = 0; $skipped = 0

foreach ($item in $pending) {
    $flags = @($item.riskFlags)

    # A conflicted or excessive line is revoked; a clean line is approved.
    # Ten per cent of clean lines are deliberately left undecided to exercise
    # the non-response policy at close.
    $isRisky = ($flags | Where-Object { $_ -like 'SOD:*UnapprovedConflict' -or $_ -like 'EXCESS:*' -or $_ -eq 'NO_HR_RECORD' }).Count -gt 0

    if ($isRisky) {
        Submit-IamReviewDecision -CampaignId $campaign.CampaignId -ItemId $item.itemId `
            -Decision 'Revoke' -Reviewer $item.reviewer `
            -Justification 'Access is not required for the current role and carries an unapproved conflict. Revoked at certification.' | Out-Null
        $revoked++
    }
    elseif ((Get-StableOffset -Seed $item.itemId -Modulus 10) -eq 0) {
        $skipped++
    }
    else {
        $justification = if ($flags.Count -gt 0) {
            'Reviewed. Access remains required for the role and the risk is accepted under the documented compensating control.'
        } else { $null }

        Submit-IamReviewDecision -CampaignId $campaign.CampaignId -ItemId $item.itemId `
            -Decision 'Approve' -Reviewer $item.reviewer -Justification $justification | Out-Null
        $approved++
    }
}

Write-Host "  Approved by reviewer : $approved"
Write-Host "  Revoked by reviewer  : $revoked" -ForegroundColor Yellow
Write-Host "  Left undecided       : $skipped" -ForegroundColor DarkYellow
Write-Note 'Undecided lines will be revoked by the non-response policy, not approved.'

# ---------------------------------------------------------------------------
Write-Step '6. Closing the campaign and executing revocations'

$stats = Complete-IamReviewCampaign -CampaignId $campaign.CampaignId -ClosedBy $Operator
$stats | Format-List

Write-Note 'Revocations are executed against the directory, not just recorded. A revoke decision that'
Write-Note 'never reaches the directory is the most common finding in a first-year audit.'

# ---------------------------------------------------------------------------
Write-Step '7. Re-running the control tests (after remediation)'

$after = Invoke-IamControlTestSuite
$after.Results | Format-Table ControlTestId, Name, Status, FindingCount, CriticalCount -AutoSize

$deltaTotal    = @($before.Findings).Count - @($after.Findings).Count
$criticalAfter = @($after.Findings | Where-Object { $_.Severity -eq 'Critical' }).Count

Write-Host ''
Write-Host ("  Findings before : {0}" -f @($before.Findings).Count)
Write-Host ("  Findings after  : {0}" -f @($after.Findings).Count)
Write-Host ("  Closed          : {0}" -f $deltaTotal) -ForegroundColor Green
Write-Host ("  Critical before : {0}  ->  after: {1}" -f $criticalBefore.Count, $criticalAfter) -ForegroundColor Green

# ---------------------------------------------------------------------------
Write-Step '8. Exporting the audit evidence pack'

$evidence = Export-IamEvidence -GeneratedBy $Operator
$evidence | Format-List

$integrity = Test-IamAuditTrailIntegrity -Detailed
Write-Host "  Audit records   : $($integrity.RecordCount)"
Write-Host "  Hash chain      : $(if ($integrity.Intact) { 'INTACT' } else { 'BROKEN' })" -ForegroundColor $(if ($integrity.Intact) { 'Green' } else { 'Red' })
Write-Note 'Every access change made in this run is in the trail, chained, and verifiable.'

Write-Host ''
Write-Host 'Demo complete.' -ForegroundColor Green
Write-Host "Evidence pack: $($evidence.OutputPath)"
Write-Host ''
