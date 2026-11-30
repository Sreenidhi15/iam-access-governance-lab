<#
    Periodic access review campaigns.

    A campaign takes a point-in-time snapshot of who holds what, assigns each
    line to a reviewer, collects decisions, and then actually executes the
    revocations. The last part is what separates a review from a survey. An
    organisation that collects certification decisions and never revokes
    anything has a control that produces paperwork and no change in access,
    and an auditor who samples revoke decisions and finds the access still in
    place will say so.

    Three design decisions here are the ones worth defending in an interview:

    1. Non-response defaults to revoke, not approve. Reviewer inaction must not
       become an implicit grant.
    2. Reviewers are shown risk context (SoD conflicts, privilege, dormancy)
       alongside each line. Reviews where the reviewer sees only a group name
       produce rubber-stamp approvals, which is worse than no review because it
       manufactures evidence of diligence that did not occur.
    3. The snapshot is immutable once the campaign opens. If access changes
       mid-campaign the decision still refers to what was reviewed, and the
       delta is reported at close.

    ISO/IEC 27001:2022  A.5.18 (Access rights), A.5.15, A.8.2
    NIST SP 800-53 r5   AC-2(j), AC-6(7)
    SOC 2 TSC           CC6.2, CC6.3
#>

function Get-IamCampaignPath {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$CampaignId)

    $config = Get-IamConfiguration
    return (Join-Path $config.Paths.Campaigns "$CampaignId.json")
}

function Get-IamCampaign {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$CampaignId)

    $path = Get-IamCampaignPath -CampaignId $CampaignId
    if (-not (Test-Path -LiteralPath $path)) {
        throw "IAMLab: campaign '$CampaignId' not found at $path"
    }

    return Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
}

function Save-IamCampaign {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Campaign)

    $config = Get-IamConfiguration
    if (-not (Test-Path -LiteralPath $config.Paths.Campaigns)) {
        New-Item -ItemType Directory -Path $config.Paths.Campaigns -Force | Out-Null
    }

    $path = Get-IamCampaignPath -CampaignId $Campaign.campaignId
    $Campaign | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $path -Encoding UTF8
    return $path
}

function Resolve-IamReviewer {
    <#
        .SYNOPSIS
            Decides who certifies a given line of a campaign.
        .DESCRIPTION
            Line manager for ordinary business access, because they are the only
            person who knows what the individual actually does. Entitlement
            owner for privileged and application access, because a line manager
            cannot meaningfully certify whether someone needs Domain Admin.
            Sponsor for guest accounts. Where no reviewer can be determined the
            line is escalated rather than silently dropped, since an
            uncertifiable entitlement is itself a finding.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Account,
        [Parameter(Mandatory)]$EntitlementDefinition
    )

    $isPrivileged = [bool](Get-IamPropertyOrDefault -InputObject $EntitlementDefinition -Name 'privileged' -Default $false)
    $accountType = Get-IamPropertyOrDefault -InputObject $Account -Name 'accountType' -Default 'User'

    if ($accountType -eq 'Guest') {
        $sponsor = Get-IamPropertyOrDefault -InputObject $Account -Name 'sponsor'
        if ($sponsor) { return @{ Reviewer = $sponsor; Basis = 'GuestSponsor' } }
        return @{ Reviewer = $null; Basis = 'Unassigned-NoSponsor' }
    }

    if ($accountType -in @('Service', 'Admin')) {
        $linked = Get-IamPropertyOrDefault -InputObject $Account -Name 'linkedUserAccount'
        if ($accountType -eq 'Admin' -and $linked) {
            return @{ Reviewer = $EntitlementDefinition.owner; Basis = 'EntitlementOwner-AdminAccount' }
        }
        return @{ Reviewer = $EntitlementDefinition.owner; Basis = 'EntitlementOwner-NonHuman' }
    }

    if ($isPrivileged) {
        return @{ Reviewer = $EntitlementDefinition.owner; Basis = 'EntitlementOwner-Privileged' }
    }

    $manager = Get-IamPropertyOrDefault -InputObject $Account -Name 'managerSamAccountName'
    if ($manager) { return @{ Reviewer = $manager; Basis = 'LineManager' } }

    return @{ Reviewer = $EntitlementDefinition.owner; Basis = 'EntitlementOwner-NoManager' }
}

function New-IamReviewCampaign {
    <#
        .SYNOPSIS
            Opens a periodic access review campaign.
        .PARAMETER Scope
            All          - every account and entitlement in the catalog
            Privileged   - privileged entitlements only (monthly cadence)
            Department   - one department, used for targeted remediation reviews
            NonHuman     - service, admin and guest accounts, which the ordinary
                           manager-led review structurally fails to cover
        .EXAMPLE
            New-IamReviewCampaign -Name 'Q1 2026 User Access Review' -Scope All
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$Name,

        [ValidateSet('All', 'Privileged', 'Department', 'NonHuman')]
        [string]$Scope = 'All',

        [string]$Department,

        [int]$DueInDays,

        [string]$OpenedBy
    )

    $config = Get-IamConfiguration
    $referenceDate = Get-IamReferenceDate

    if ($Scope -eq 'Department' -and -not $Department) {
        throw "IAMLab: -Department is required when -Scope is Department."
    }

    $due = if ($PSBoundParameters.ContainsKey('DueInDays')) { $DueInDays } else { [int]$config.controlThresholds.campaignCompletionTargetDays }
    if (-not $due) { $due = 21 }

    $campaignId = "CAMP-{0}-{1}" -f $referenceDate.ToString('yyyyMMdd'), (Get-IamStringHash -Value "$Name$Scope$Department").Substring(0, 6).ToUpperInvariant()

    # Risk context is computed once and attached to the relevant lines, so the
    # reviewer sees why a line might deserve more than a glance.
    Write-Verbose 'IAMLab: computing risk context for campaign lines'
    $sodFindings       = @(Invoke-IamSodAnalysis)
    $dormantFindings   = @(Invoke-IamDormantAccountReview)
    $moverFindings     = @(Invoke-IamMoverReconciliation)
    $orphanFindings    = @(Invoke-IamOrphanAccountReview)

    $accounts = @(Get-IamDirectoryAccountList | Where-Object { $_.enabled })

    switch ($Scope) {
        'Department' { $accounts = @($accounts | Where-Object { $_.department -eq $Department }) }
        'NonHuman'   { $accounts = @($accounts | Where-Object { $_.accountType -in @('Service', 'Admin', 'Guest') }) }
    }

    $items = New-Object System.Collections.Generic.List[object]

    foreach ($account in $accounts) {
        foreach ($grant in @($account.entitlements)) {
            $definition = Get-IamEntitlement -EntitlementId $grant.entitlementId

            if (-not $definition) {
                # Unmanaged entitlement: still reviewed, flagged so the reviewer
                # knows the catalog does not describe it.
                $definition = [PSCustomObject]@{
                    entitlementId = $grant.entitlementId
                    displayName   = "UNMANAGED: $($grant.entitlementId)"
                    system        = 'Unknown'
                    type          = 'Unknown'
                    riskLevel     = 'High'
                    owner         = 'it.security'
                    sodFunctions  = @()
                }
            }

            $isPrivileged = [bool](Get-IamPropertyOrDefault -InputObject $definition -Name 'privileged' -Default $false)

            if ($Scope -eq 'Privileged' -and -not $isPrivileged) { continue }

            # Birthright access for an active worker in a current role is the
            # lowest-value thing a reviewer can look at, and it is the bulk of
            # the volume. Low risk birthright lines are auto-certified with the
            # basis recorded, so reviewer attention goes to the lines that
            # actually carry risk. This is a defensible and common design, but
            # it must be explicit in the evidence rather than hidden.
            $autoCertify = ($grant.source -eq 'Birthright' -and
                            $definition.riskLevel -eq 'Low' -and
                            -not $isPrivileged -and
                            $account.accountType -eq 'User')

            $riskFlags = New-Object System.Collections.Generic.List[string]

            foreach ($f in $sodFindings) {
                if ($f.SamAccountName -ne $account.samAccountName) { continue }
                $involved = @($f.Evidence['entitlementsSideA']) + @($f.Evidence['entitlementsSideB'])
                if ($involved -contains $grant.entitlementId) {
                    $riskFlags.Add("SOD:$($f.Evidence['conflictId']):$($f.Evidence['disposition'])")
                }
            }
            foreach ($f in $moverFindings) {
                if ($f.SamAccountName -eq $account.samAccountName -and $f.EntitlementId -eq $grant.entitlementId) {
                    $riskFlags.Add("EXCESS:$($f.Category)")
                }
            }
            if (@($dormantFindings | Where-Object { $_.SamAccountName -eq $account.samAccountName }).Count -gt 0) {
                $riskFlags.Add('DORMANT')
            }
            if (@($orphanFindings | Where-Object { $_.SamAccountName -eq $account.samAccountName }).Count -gt 0) {
                $riskFlags.Add('NO_HR_RECORD')
            }
            if ($isPrivileged) { $riskFlags.Add('PRIVILEGED') }
            if (-not $grant.ticket -and $grant.source -notin @('Birthright', 'Directory')) { $riskFlags.Add('NO_REQUEST_RECORD') }

            # Any risk flag overrides auto-certification.
            if ($riskFlags.Count -gt 0) { $autoCertify = $false }

            $reviewerInfo = Resolve-IamReviewer -Account $account -EntitlementDefinition $definition

            $itemId = "ITEM-" + (Get-IamStringHash -Value "$campaignId|$($account.samAccountName)|$($grant.entitlementId)").Substring(0, 10).ToUpperInvariant()

            $items.Add([PSCustomObject]@{
                itemId            = $itemId
                samAccountName    = $account.samAccountName
                displayName       = $account.displayName
                department        = $account.department
                jobTitle          = $account.jobTitle
                roleId            = $account.roleId
                accountType       = $account.accountType
                entitlementId     = $definition.entitlementId
                entitlementName   = $definition.displayName
                system            = $definition.system
                riskLevel         = $definition.riskLevel
                privileged        = $isPrivileged
                grantSource       = $grant.source
                grantedOn         = $grant.grantedOn
                grantedBy         = $grant.grantedBy
                ticket            = $grant.ticket
                reviewer          = $reviewerInfo.Reviewer
                reviewerBasis     = $reviewerInfo.Basis
                riskFlags         = $riskFlags.ToArray()
                status            = $(if ($autoCertify) { 'AutoCertified' } else { 'Pending' })
                decision          = $(if ($autoCertify) { 'Approve' } else { $null })
                decidedBy         = $(if ($autoCertify) { 'automation:auto-certification' } else { $null })
                decidedOn         = $(if ($autoCertify) { $referenceDate.ToString('yyyy-MM-dd') } else { $null })
                justification     = $(if ($autoCertify) { 'Low risk birthright entitlement for an active worker in a current role; auto-certified under the campaign policy.' } else { $null })
                revocationStatus  = $null
            })
        }
    }

    $campaign = [PSCustomObject]@{
        campaignId      = $campaignId
        name            = $Name
        scope           = $Scope
        department      = $Department
        status          = 'Open'
        asOfDate        = $referenceDate.ToString('yyyy-MM-dd')
        openedOn        = $referenceDate.ToString('yyyy-MM-dd')
        openedBy        = $OpenedBy
        dueDate         = $referenceDate.AddDays($due).ToString('yyyy-MM-dd')
        escalationDate  = $referenceDate.AddDays([int]$config.reviewCampaign.escalationAfterDays).ToString('yyyy-MM-dd')
        nonResponsePolicy = $config.reviewCampaign.defaultDispositionOnNonResponse
        closedOn        = $null
        itemCount       = $items.Count
        items           = $items.ToArray()
    }

    if ($PSCmdlet.ShouldProcess($campaignId, "Open access review campaign with $($items.Count) line(s)")) {
        $path = Save-IamCampaign -Campaign $campaign

        Write-IamAuditEvent -EventType 'ReviewCampaignOpened' -Action 'New-IamReviewCampaign' `
            -Actor $OpenedBy -CorrelationId $campaignId `
            -ControlReferences @('AC-2', 'AC-6(7)', 'A.5.18', 'CC6.2', 'CC6.3') `
            -Details @{
                campaignId     = $campaignId
                name           = $Name
                scope          = $Scope
                department     = $Department
                itemCount      = $items.Count
                pendingCount   = @($items | Where-Object { $_.status -eq 'Pending' }).Count
                autoCertified  = @($items | Where-Object { $_.status -eq 'AutoCertified' }).Count
                reviewerCount  = @($items | ForEach-Object { $_.reviewer } | Sort-Object -Unique).Count
                dueDate        = $campaign.dueDate
            } | Out-Null

        Write-Verbose "IAMLab: campaign written to $path"
    }

    return [PSCustomObject]@{
        CampaignId    = $campaignId
        Name          = $Name
        Scope         = $Scope
        TotalItems    = $items.Count
        Pending       = @($items | Where-Object { $_.status -eq 'Pending' }).Count
        AutoCertified = @($items | Where-Object { $_.status -eq 'AutoCertified' }).Count
        Flagged       = @($items | Where-Object { $_.riskFlags.Count -gt 0 }).Count
        Reviewers     = @($items | ForEach-Object { $_.reviewer } | Sort-Object -Unique)
        DueDate       = $campaign.dueDate
    }
}

function Submit-IamReviewDecision {
    <#
        .SYNOPSIS
            Records a reviewer's certification decision against a campaign line.
        .PARAMETER Decision
            Approve  - access remains appropriate
            Revoke   - access is no longer required
            Modify   - access should be reduced; requires a note describing the
                       target state, and is treated as revoke-then-request
        .PARAMETER Reviewer
            The person making the decision. Validated against the assigned
            reviewer unless -Override is supplied, because a decision recorded
            against the wrong reviewer is worthless as evidence.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$CampaignId,

        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [string]$ItemId,

        [Parameter(Mandatory)]
        [ValidateSet('Approve', 'Revoke', 'Modify')]
        [string]$Decision,

        [Parameter(Mandatory)]
        [string]$Reviewer,

        [string]$Justification,

        [switch]$Override
    )

    begin {
        $campaign = Get-IamCampaign -CampaignId $CampaignId
        if ($campaign.status -ne 'Open') {
            throw "IAMLab: campaign '$CampaignId' has status '$($campaign.status)'. Decisions can only be recorded against an open campaign."
        }
        $referenceDate = Get-IamReferenceDate
        $dirty = $false
    }

    process {
        $item = @($campaign.items) | Where-Object { $_.itemId -eq $ItemId } | Select-Object -First 1
        if (-not $item) { throw "IAMLab: item '$ItemId' not found in campaign '$CampaignId'." }

        if ($item.reviewer -ne $Reviewer -and -not $Override) {
            throw "IAMLab: '$ItemId' is assigned to '$($item.reviewer)' but the decision was submitted by '$Reviewer'. Use -Override only where a documented delegation exists; the override is recorded in the audit trail."
        }

        # Revoking high risk access without saying why leaves the remediation
        # unexplainable six months later when someone asks what happened.
        if ($Decision -ne 'Approve' -and -not $Justification) {
            throw "IAMLab: a justification is required for a '$Decision' decision."
        }

        if ($Decision -eq 'Approve' -and $item.riskFlags.Count -gt 0 -and -not $Justification) {
            throw "IAMLab: item '$ItemId' carries risk flags [$($item.riskFlags -join ', ')]. Approving flagged access requires a recorded justification; a bare approval on a flagged line is precisely what an auditor will challenge."
        }

        if ($PSCmdlet.ShouldProcess($ItemId, "Record decision: $Decision")) {
            $item.status        = 'Decided'
            $item.decision      = $Decision
            $item.decidedBy     = $Reviewer
            $item.decidedOn     = $referenceDate.ToString('yyyy-MM-dd')
            $item.justification = $Justification
            $dirty = $true

            Write-IamAuditEvent -EventType 'ReviewDecisionRecorded' -Action 'Submit-IamReviewDecision' `
                -Subject $item.samAccountName -Actor $Reviewer -CorrelationId $CampaignId `
                -ControlReferences @('AC-2', 'A.5.18', 'CC6.2') `
                -Details @{
                    campaignId    = $CampaignId
                    itemId        = $ItemId
                    entitlementId = $item.entitlementId
                    decision      = $Decision
                    justification = $Justification
                    riskFlags     = @($item.riskFlags)
                    assignedTo    = $item.reviewer
                    override      = [bool]$Override
                } | Out-Null
        }

        [PSCustomObject]@{
            ItemId        = $ItemId
            SamAccountName= $item.samAccountName
            EntitlementId = $item.entitlementId
            Decision      = $Decision
            Reviewer      = $Reviewer
        }
    }

    end {
        if ($dirty) { Save-IamCampaign -Campaign $campaign | Out-Null }
    }
}

function Complete-IamReviewCampaign {
    <#
        .SYNOPSIS
            Closes a campaign, applies the non-response policy and executes
            revocations.
        .DESCRIPTION
            Closing does four things:

              1. Applies the non-response default to undecided lines.
              2. Executes every revoke decision against the directory.
              3. Detects access that changed between the snapshot and close.
              4. Writes a closure record and summary statistics.

            Step 2 is the one that matters. A revoke decision that is never
            executed is the most common finding in a first-year SOC 2 or ISO
            audit of an access review programme, because the review itself looks
            complete on paper.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$CampaignId,

        [switch]$SkipRevocation,

        [string]$ClosedBy
    )

    $config = Get-IamConfiguration
    $referenceDate = Get-IamReferenceDate
    $campaign = Get-IamCampaign -CampaignId $CampaignId

    if ($campaign.status -ne 'Open') {
        throw "IAMLab: campaign '$CampaignId' is already '$($campaign.status)'."
    }

    $nonResponsePolicy = $config.reviewCampaign.defaultDispositionOnNonResponse

    # 1. Non-response
    $nonResponded = @($campaign.items | Where-Object { $_.status -eq 'Pending' })
    foreach ($item in $nonResponded) {
        $item.status        = 'NonResponse'
        $item.decision      = $nonResponsePolicy
        $item.decidedBy     = 'automation:non-response-policy'
        $item.decidedOn     = $referenceDate.ToString('yyyy-MM-dd')
        $item.justification = "No decision was recorded by $($item.reviewer) before campaign close. The campaign policy treats non-response as $nonResponsePolicy."

        Write-IamAuditEvent -EventType 'ReviewNonResponse' -Action 'Complete-IamReviewCampaign' `
            -Subject $item.samAccountName -Actor $ClosedBy -CorrelationId $CampaignId -Outcome 'Informational' `
            -ControlReferences @('AC-2', 'A.5.18', 'CC6.2') `
            -Details @{
                campaignId    = $CampaignId
                itemId        = $item.itemId
                entitlementId = $item.entitlementId
                assignedTo    = $item.reviewer
                appliedPolicy = $nonResponsePolicy
            } | Out-Null
    }

    # 2. Execute revocations
    $toRevoke = @($campaign.items | Where-Object { $_.decision -in @('Revoke', 'Modify') })
    $revokedCount = 0
    $revokeFailures = 0

    if (-not $SkipRevocation) {
        foreach ($item in $toRevoke) {
            if ($PSCmdlet.ShouldProcess("$($item.samAccountName) -> $($item.entitlementId)", 'Execute review revocation')) {
                try {
                    Invoke-IamRevocation -SamAccountName $item.samAccountName `
                        -EntitlementId $item.entitlementId `
                        -Reason 'AccessReviewDecision' `
                        -CampaignId $CampaignId `
                        -DecisionId $item.itemId `
                        -PerformedBy $ClosedBy | Out-Null

                    $item.revocationStatus = 'Executed'
                    $revokedCount++
                }
                catch {
                    $item.revocationStatus = "Failed: $($_.Exception.Message)"
                    $revokeFailures++
                    Write-Warning "IAMLab: revocation failed for $($item.samAccountName) -> $($item.entitlementId): $($_.Exception.Message)"
                }
            }
        }
    }
    else {
        foreach ($item in $toRevoke) { $item.revocationStatus = 'NotExecuted-Skipped' }
    }

    # 3. Snapshot drift
    $drift = New-Object System.Collections.Generic.List[object]
    foreach ($item in @($campaign.items | Where-Object { $_.decision -eq 'Approve' })) {
        $account = Get-IamDirectoryAccount -SamAccountName $item.samAccountName
        if (-not $account) {
            $drift.Add([PSCustomObject]@{ itemId = $item.itemId; samAccountName = $item.samAccountName; change = 'AccountRemoved' })
            continue
        }
        $stillHeld = @($account.entitlements | Where-Object { $_.entitlementId -eq $item.entitlementId }).Count -gt 0
        if (-not $stillHeld) {
            $drift.Add([PSCustomObject]@{ itemId = $item.itemId; samAccountName = $item.samAccountName; entitlementId = $item.entitlementId; change = 'RemovedOutsideCampaign' })
        }
    }

    # 4. Close
    $stats = [PSCustomObject]@{
        totalItems        = @($campaign.items).Count
        autoCertified     = @($campaign.items | Where-Object { $_.status -eq 'AutoCertified' }).Count
        reviewerDecided   = @($campaign.items | Where-Object { $_.status -eq 'Decided' }).Count
        nonResponse       = $nonResponded.Count
        approved          = @($campaign.items | Where-Object { $_.decision -eq 'Approve' }).Count
        revoked           = @($campaign.items | Where-Object { $_.decision -eq 'Revoke' }).Count
        modified          = @($campaign.items | Where-Object { $_.decision -eq 'Modify' }).Count
        revocationsExecuted = $revokedCount
        revocationFailures  = $revokeFailures
        flaggedItems      = @($campaign.items | Where-Object { $_.riskFlags.Count -gt 0 }).Count
        snapshotDrift     = $drift.Count
        responseRatePct   = $(
            $reviewable = @($campaign.items | Where-Object { $_.status -ne 'AutoCertified' }).Count
            if ($reviewable -gt 0) {
                [Math]::Round((@($campaign.items | Where-Object { $_.status -eq 'Decided' }).Count / $reviewable) * 100, 1)
            } else { 100 }
        )
    }

    $campaign.status   = 'Closed'
    $campaign.closedOn = $referenceDate.ToString('yyyy-MM-dd')
    Add-Member -InputObject $campaign -MemberType NoteProperty -Name 'statistics' -Value $stats -Force
    Add-Member -InputObject $campaign -MemberType NoteProperty -Name 'snapshotDrift' -Value $drift.ToArray() -Force
    Add-Member -InputObject $campaign -MemberType NoteProperty -Name 'closedBy' -Value $ClosedBy -Force

    if ($PSCmdlet.ShouldProcess($CampaignId, 'Close campaign')) {
        Save-IamCampaign -Campaign $campaign | Out-Null

        Write-IamAuditEvent -EventType 'ReviewCampaignClosed' -Action 'Complete-IamReviewCampaign' `
            -Actor $ClosedBy -CorrelationId $CampaignId `
            -Outcome $(if ($revokeFailures -gt 0) { 'Failure' } else { 'Success' }) `
            -ControlReferences @('AC-2', 'AC-6(7)', 'A.5.18', 'CC6.2', 'CC6.3') `
            -Details @{
                campaignId          = $CampaignId
                totalItems          = $stats.totalItems
                approved            = $stats.approved
                revoked             = $stats.revoked
                nonResponse         = $stats.nonResponse
                revocationsExecuted = $stats.revocationsExecuted
                revocationFailures  = $stats.revocationFailures
                responseRatePct     = $stats.responseRatePct
            } | Out-Null
    }

    return $stats
}
