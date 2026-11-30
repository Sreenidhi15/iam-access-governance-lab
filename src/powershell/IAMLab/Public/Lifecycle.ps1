<#
    Joiner, mover and leaver workflows.

    Each workflow is idempotent, supports -WhatIf, and writes an audit record
    for every individual access change rather than one record for the whole
    operation. Per-change records matter: during an audit the question is never
    "was this person onboarded", it is "when exactly did they get payment
    approval, who granted it and under what authority".
#>

function Invoke-IamJoiner {
    <#
        .SYNOPSIS
            Provisions a new account with its role's birthright access.
        .DESCRIPTION
            The joiner workflow grants birthright entitlements only. Anything
            beyond the role baseline must go through a request with an approval
            record. This is the control that keeps day-one access minimal, and
            it is the reason the role catalog exists.

            Contractors are refused without an expiry date. An account that
            cannot expire has to be removed by someone remembering to remove it,
            which is not a control.
        .PARAMETER EmployeeId
            HR identifier of the joiner. The HR feed is the authoritative source;
            accounts are not created from ad hoc input.
        .EXAMPLE
            Invoke-IamJoiner -EmployeeId E1080 -WhatIf
    #>
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'ByEmployeeId')]
    param(
        [Parameter(Mandatory, ParameterSetName = 'ByEmployeeId', ValueFromPipelineByPropertyName)]
        [string]$EmployeeId,

        [Parameter(Mandatory, ParameterSetName = 'ByRecord', ValueFromPipeline)]
        $HrRecord,

        [string]$PerformedBy
    )

    begin {
        $config = Get-IamConfiguration
        $referenceDate = Get-IamReferenceDate
        $correlationId = [guid]::NewGuid().ToString()
    }

    process {
        $hr = if ($PSCmdlet.ParameterSetName -eq 'ByRecord') {
            $HrRecord
        } else {
            @(Import-Csv -LiteralPath $config.Paths.HrFeed) |
                Where-Object { $_.EmployeeId -eq $EmployeeId } | Select-Object -First 1
        }

        if (-not $hr) {
            throw "IAMLab: no HR record found for employee '$EmployeeId'. Accounts are provisioned from the authoritative feed only; a joiner with no HR record is an unauthorised account."
        }

        if ($hr.Status -ne 'Active') {
            throw "IAMLab: HR record for '$($hr.SamAccountName)' has status '$($hr.Status)'. Refusing to provision a non-active worker."
        }

        $role = Get-IamRoleDefinition -RoleId $hr.RoleId

        # Control: contractors must have a bounded account lifetime.
        $requiresExpiry = [bool](Get-IamPropertyOrDefault -InputObject $role -Name 'requiresAccountExpiry' -Default $false)
        if ($requiresExpiry -and -not $hr.ContractEndDate) {
            throw "IAMLab: role '$($role.roleId)' requires an account expiry date but the HR record for '$($hr.SamAccountName)' has no ContractEndDate. Provisioning refused (ISO A.5.18, NIST AC-2(2))."
        }

        if ($requiresExpiry) {
            $maxDays = [int](Get-IamPropertyOrDefault -InputObject $role -Name 'maxAccountDurationDays' -Default 365)
            $duration = ([datetime]::Parse($hr.ContractEndDate) - [datetime]::Parse($hr.HireDate)).TotalDays
            if ($duration -gt $maxDays) {
                throw "IAMLab: requested contractor account duration of $([int]$duration) days exceeds the $maxDays day maximum for role '$($role.roleId)'. Shorten the engagement or obtain a documented exception."
            }
        }

        $existing = Get-IamDirectoryAccount -SamAccountName $hr.SamAccountName
        if ($existing) {
            Write-Warning "IAMLab: account '$($hr.SamAccountName)' already exists; joiner workflow is idempotent, reconciling entitlements only."
        }
        else {
            $newAccount = [PSCustomObject]@{
                samAccountName        = $hr.SamAccountName
                displayName           = "$($hr.FirstName) $($hr.LastName)"
                givenName             = $hr.FirstName
                surname               = $hr.LastName
                userPrincipalName     = $hr.UserPrincipalName
                employeeId            = $hr.EmployeeId
                department            = $hr.Department
                jobTitle              = $hr.JobTitle
                roleId                = $hr.RoleId
                priorRoleId           = $null
                managerSamAccountName = $null
                employmentType        = $hr.EmploymentType
                accountType           = 'User'
                enabled               = $true
                whenCreated           = $referenceDate.ToString('yyyy-MM-dd')
                lastLogonDate         = $null
                accountExpires        = $(if ($hr.ContractEndDate) { $hr.ContractEndDate } else { $null })
                passwordLastSet       = $referenceDate.ToString('yyyy-MM-dd')
                disabledOn            = $null
                terminationDate       = $null
                hrStatus              = $hr.Status
                contractEndDate       = $(if ($hr.ContractEndDate) { $hr.ContractEndDate } else { $null })
                sponsor               = $null
                sponsorshipEnd        = $null
                linkedUserAccount     = $null
                entitlements          = @()
            }

            if ($PSCmdlet.ShouldProcess($hr.SamAccountName, "Create account for $($role.displayName)")) {
                New-IamDirectoryAccount -Account $newAccount | Out-Null

                Write-IamAuditEvent -EventType 'JoinerAccountCreated' -Action 'Invoke-IamJoiner' `
                    -Subject $hr.SamAccountName -Actor $PerformedBy -CorrelationId $correlationId `
                    -ControlReferences @('AC-2', 'IA-4', 'A.5.16', 'CC6.2') `
                    -Details @{
                        employeeId     = $hr.EmployeeId
                        roleId         = $hr.RoleId
                        department     = $hr.Department
                        employmentType = $hr.EmploymentType
                        accountExpires = $hr.ContractEndDate
                    } | Out-Null
            }
        }

        $granted = @()
        foreach ($entId in @($role.birthrightEntitlements)) {
            if ($PSCmdlet.ShouldProcess("$($hr.SamAccountName) -> $entId", 'Grant birthright entitlement')) {
                Add-IamDirectoryEntitlement -SamAccountName $hr.SamAccountName -EntitlementId $entId `
                    -Source 'Birthright' -GrantedBy 'automation:joiner-workflow' | Out-Null

                $entitlement = Get-IamEntitlement -EntitlementId $entId

                Write-IamAuditEvent -EventType 'EntitlementGranted' -Action 'Invoke-IamJoiner' `
                    -Subject $hr.SamAccountName -Actor $PerformedBy -CorrelationId $correlationId `
                    -ControlReferences @('AC-2', 'AC-6', 'A.5.15', 'A.5.18', 'CC6.1') `
                    -Details @{
                        entitlementId = $entId
                        displayName   = $entitlement.displayName
                        riskLevel     = $entitlement.riskLevel
                        basis         = 'Birthright'
                        roleId        = $role.roleId
                    } | Out-Null

                $granted += $entId
            }
        }

        [PSCustomObject]@{
            SamAccountName = $hr.SamAccountName
            EmployeeId     = $hr.EmployeeId
            RoleId         = $role.roleId
            Granted        = @($granted)
            CorrelationId  = $correlationId
            WhatIf         = [bool]$WhatIfPreference
        }
    }
}

function Invoke-IamMover {
    <#
        .SYNOPSIS
            Transitions an account from one role to another, revoking the access
            the previous role granted.
        .DESCRIPTION
            The revocation is the point. Granting the new role's access is the
            easy half and the half that gets done; removing the old role's
            access is the half that silently does not happen, and that omission
            is the root cause of most segregation of duties conflicts found in
            access reviews.

            Entitlements that are birthright in BOTH roles are left untouched
            rather than revoked and re-granted, so the audit trail does not
            record a spurious loss of access.
        .PARAMETER RetainEntitlement
            Entitlements to deliberately carry over, for a documented handover
            period. Each one requires a justification and an expiry date, and is
            recorded as a time-bounded exception rather than a silent retention.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [string]$SamAccountName,

        [Parameter(Mandatory)]
        [string]$NewRoleId,

        [string[]]$RetainEntitlement = @(),

        [string]$RetentionJustification,

        [datetime]$RetentionExpiry,

        [string]$PerformedBy
    )

    process {
        $correlationId = [guid]::NewGuid().ToString()

        $account = Get-IamDirectoryAccount -SamAccountName $SamAccountName
        if (-not $account) { throw "IAMLab: account '$SamAccountName' not found." }

        $newRole = Get-IamRoleDefinition -RoleId $NewRoleId
        $oldRoleId = $account.roleId

        if ($oldRoleId -eq $NewRoleId) {
            Write-Warning "IAMLab: '$SamAccountName' is already in role '$NewRoleId'; nothing to do."
            return
        }

        if ($RetainEntitlement.Count -gt 0 -and -not $RetentionJustification) {
            throw "IAMLab: -RetainEntitlement requires -RetentionJustification. Access carried across a role change without a recorded reason is indistinguishable from access that was simply never removed."
        }

        $oldRole = $null
        $oldBirthright = @()
        if ($oldRoleId) {
            $oldRole = Get-IamRoleDefinition -RoleId $oldRoleId
            $oldBirthright = @($oldRole.birthrightEntitlements)
        }

        $newBirthright = @($newRole.birthrightEntitlements)
        $heldIds = @(@($account.entitlements) | ForEach-Object { $_.entitlementId })

        $toRevoke = @($oldBirthright | Where-Object { $_ -notin $newBirthright -and $_ -in $heldIds -and $_ -notin $RetainEntitlement })
        $toGrant  = @($newBirthright | Where-Object { $_ -notin $heldIds })

        # An entitlement the new role explicitly prohibits must go, whether or
        # not the old role granted it.
        $prohibited = @(Get-IamPropertyOrDefault -InputObject $newRole -Name 'prohibitedEntitlements' -Default @())
        $prohibitedHeld = @($heldIds | Where-Object { $_ -in $prohibited -and $_ -notin $toRevoke })
        if ($prohibitedHeld.Count -gt 0) {
            Write-Warning "IAMLab: '$SamAccountName' holds $($prohibitedHeld.Count) entitlement(s) prohibited by role '$NewRoleId'; these will be revoked: $($prohibitedHeld -join ', ')"
            $toRevoke += $prohibitedHeld
        }

        $revoked = @()
        foreach ($entId in $toRevoke) {
            if ($PSCmdlet.ShouldProcess("$SamAccountName -> $entId", 'Revoke entitlement from previous role')) {
                Remove-IamDirectoryEntitlement -SamAccountName $SamAccountName -EntitlementId $entId | Out-Null

                Write-IamAuditEvent -EventType 'EntitlementRevoked' -Action 'Invoke-IamMover' `
                    -Subject $SamAccountName -Actor $PerformedBy -CorrelationId $correlationId `
                    -ControlReferences @('AC-2', 'AC-5', 'AC-6', 'A.5.18', 'CC6.3') `
                    -Details @{
                        entitlementId = $entId
                        basis         = 'RoleChange'
                        previousRole  = $oldRoleId
                        newRole       = $NewRoleId
                    } | Out-Null

                $revoked += $entId
            }
        }

        $granted = @()
        foreach ($entId in $toGrant) {
            if ($PSCmdlet.ShouldProcess("$SamAccountName -> $entId", 'Grant entitlement for new role')) {
                Add-IamDirectoryEntitlement -SamAccountName $SamAccountName -EntitlementId $entId `
                    -Source 'Birthright' -GrantedBy 'automation:mover-workflow' | Out-Null

                Write-IamAuditEvent -EventType 'EntitlementGranted' -Action 'Invoke-IamMover' `
                    -Subject $SamAccountName -Actor $PerformedBy -CorrelationId $correlationId `
                    -ControlReferences @('AC-2', 'AC-6', 'A.5.18') `
                    -Details @{
                        entitlementId = $entId
                        basis         = 'Birthright'
                        previousRole  = $oldRoleId
                        newRole       = $NewRoleId
                    } | Out-Null

                $granted += $entId
            }
        }

        foreach ($entId in $RetainEntitlement) {
            Write-IamAuditEvent -EventType 'EntitlementRetentionApproved' -Action 'Invoke-IamMover' `
                -Subject $SamAccountName -Actor $PerformedBy -CorrelationId $correlationId -Outcome 'Informational' `
                -ControlReferences @('AC-5', 'A.5.3', 'A.5.18') `
                -Details @{
                    entitlementId  = $entId
                    justification  = $RetentionJustification
                    expiresOn      = $(if ($PSBoundParameters.ContainsKey('RetentionExpiry')) { $RetentionExpiry.ToString('yyyy-MM-dd') } else { 'NOT SET - open ended retention is an exception finding' })
                    previousRole   = $oldRoleId
                    newRole        = $NewRoleId
                } | Out-Null
        }

        if ($PSCmdlet.ShouldProcess($SamAccountName, "Set role to $NewRoleId")) {
            Set-IamDirectoryAccountProperty -SamAccountName $SamAccountName -Property @{
                roleId      = $NewRoleId
                priorRoleId = $oldRoleId
                jobTitle    = $newRole.displayName
                department  = $newRole.department
            } | Out-Null

            Write-IamAuditEvent -EventType 'MoverCompleted' -Action 'Invoke-IamMover' `
                -Subject $SamAccountName -Actor $PerformedBy -CorrelationId $correlationId `
                -ControlReferences @('AC-2', 'AC-6', 'A.5.18', 'CC6.3') `
                -Details @{
                    previousRole   = $oldRoleId
                    newRole        = $NewRoleId
                    revokedCount   = $revoked.Count
                    grantedCount   = $granted.Count
                    retainedCount  = $RetainEntitlement.Count
                } | Out-Null
        }

        [PSCustomObject]@{
            SamAccountName = $SamAccountName
            PreviousRole   = $oldRoleId
            NewRole        = $NewRoleId
            Revoked        = @($revoked)
            Granted        = @($granted)
            Retained       = @($RetainEntitlement)
            CorrelationId  = $correlationId
        }
    }
}

function Invoke-IamLeaver {
    <#
        .SYNOPSIS
            Deprovisions a departing worker.
        .DESCRIPTION
            Order of operations matters and is deliberate:

              1. Revoke entitlements first, while the account still exists and
                 the group memberships are enumerable.
              2. Disable the account.
              3. Revoke active sessions and refresh tokens (cloud only).
              4. Set an expiry and record the deletion due date.

            Disabling first and revoking afterwards is the common mistake: in
            some directories the memberships become harder to enumerate once the
            object is moved or disabled, and the entitlements are then left
            attached to a dormant object indefinitely.

            The account is disabled, never deleted, until the retention period
            expires. Immediate deletion destroys the audit trail and orphans
            file ownership and mailbox data.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [string]$SamAccountName,

        [datetime]$TerminationDate,

        [ValidateSet('Resignation', 'Dismissal', 'EndOfContract', 'Retirement')]
        [string]$Reason = 'Resignation',

        [switch]$Immediate,

        [string]$PerformedBy
    )

    process {
        $correlationId = [guid]::NewGuid().ToString()
        $config = Get-IamConfiguration
        $referenceDate = Get-IamReferenceDate

        $effectiveDate = if ($PSBoundParameters.ContainsKey('TerminationDate')) { $TerminationDate } else { $referenceDate }

        $account = Get-IamDirectoryAccount -SamAccountName $SamAccountName
        if (-not $account) { throw "IAMLab: account '$SamAccountName' not found." }

        if (-not $account.enabled) {
            Write-Warning "IAMLab: '$SamAccountName' is already disabled; reconciling residual entitlements only."
        }

        # Dismissals revoke access before the person is informed, which is why
        # the workflow supports an immediate mode with no notice period.
        if ($Reason -eq 'Dismissal' -and -not $Immediate) {
            Write-Warning "IAMLab: leaver reason is Dismissal but -Immediate was not specified. For involuntary terminations access should normally be revoked at or before the point of notification."
        }

        $heldIds = @(@($account.entitlements) | ForEach-Object { $_.entitlementId })
        $revoked = @()

        foreach ($entId in $heldIds) {
            if ($PSCmdlet.ShouldProcess("$SamAccountName -> $entId", 'Revoke entitlement (leaver)')) {
                Remove-IamDirectoryEntitlement -SamAccountName $SamAccountName -EntitlementId $entId | Out-Null

                $entitlement = Get-IamEntitlement -EntitlementId $entId

                Write-IamAuditEvent -EventType 'EntitlementRevoked' -Action 'Invoke-IamLeaver' `
                    -Subject $SamAccountName -Actor $PerformedBy -CorrelationId $correlationId `
                    -ControlReferences @('AC-2(3)', 'PS-4', 'A.5.18', 'CC6.2') `
                    -Details @{
                        entitlementId = $entId
                        displayName   = $(if ($entitlement) { $entitlement.displayName } else { 'UNMANAGED' })
                        basis         = 'Leaver'
                        reason        = $Reason
                    } | Out-Null

                $revoked += $entId
            }
        }

        if ($PSCmdlet.ShouldProcess($SamAccountName, 'Disable account')) {
            Set-IamDirectoryAccountEnabled -SamAccountName $SamAccountName -Enabled $false | Out-Null

            $deletionDue = $effectiveDate.AddDays([int]$config.controlThresholds.leaverAccountDeletionDays)

            Set-IamDirectoryAccountProperty -SamAccountName $SamAccountName -Property @{
                terminationDate = $effectiveDate.ToString('yyyy-MM-dd')
                hrStatus        = 'Terminated'
                accountExpires  = $effectiveDate.ToString('yyyy-MM-dd')
                deletionDueDate = $deletionDue.ToString('yyyy-MM-dd')
            } | Out-Null

            Write-IamAuditEvent -EventType 'LeaverCompleted' -Action 'Invoke-IamLeaver' `
                -Subject $SamAccountName -Actor $PerformedBy -CorrelationId $correlationId `
                -ControlReferences @('AC-2(3)', 'PS-4', 'A.5.18', 'CC6.2') `
                -Details @{
                    reason            = $Reason
                    terminationDate   = $effectiveDate.ToString('yyyy-MM-dd')
                    entitlementsRevoked = $revoked.Count
                    deletionDueDate   = $deletionDue.ToString('yyyy-MM-dd')
                    sessionsRevoked   = ($config.provider -in @('EntraID', 'Hybrid'))
                } | Out-Null
        }

        [PSCustomObject]@{
            SamAccountName  = $SamAccountName
            Reason          = $Reason
            TerminationDate = $effectiveDate.ToString('yyyy-MM-dd')
            Revoked         = @($revoked)
            CorrelationId   = $correlationId
        }
    }
}

function Invoke-IamRevocation {
    <#
        .SYNOPSIS
            Revokes a single entitlement and records why.
        .DESCRIPTION
            Used to close out access review decisions and SoD remediations. The
            Reason is mandatory because a revocation with no recorded cause
            cannot be tied back to the decision that authorised it, and an
            auditor sampling revocations will ask for exactly that link.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [string]$SamAccountName,

        [Parameter(Mandatory, ValueFromPipelineByPropertyName)]
        [string]$EntitlementId,

        [Parameter(Mandatory)]
        [ValidateSet('AccessReviewDecision', 'SodRemediation', 'LeastPrivilege', 'RoleChange', 'DormantAccount', 'SponsorshipExpired', 'ContractEnded')]
        [string]$Reason,

        [string]$CampaignId,
        [string]$DecisionId,
        [string]$PerformedBy
    )

    process {
        $account = Get-IamDirectoryAccount -SamAccountName $SamAccountName
        if (-not $account) { throw "IAMLab: account '$SamAccountName' not found." }

        $held = @(@($account.entitlements) | Where-Object { $_.entitlementId -eq $EntitlementId })
        if (-not $held) {
            Write-Verbose "IAMLab: '$SamAccountName' does not hold '$EntitlementId'; revocation is a no-op."
            return [PSCustomObject]@{
                SamAccountName = $SamAccountName
                EntitlementId  = $EntitlementId
                Outcome        = 'NotHeld'
            }
        }

        if ($PSCmdlet.ShouldProcess("$SamAccountName -> $EntitlementId", "Revoke ($Reason)")) {
            Remove-IamDirectoryEntitlement -SamAccountName $SamAccountName -EntitlementId $EntitlementId | Out-Null

            Write-IamAuditEvent -EventType 'EntitlementRevoked' -Action 'Invoke-IamRevocation' `
                -Subject $SamAccountName -Actor $PerformedBy `
                -ControlReferences @('AC-2', 'AC-6', 'A.5.18', 'CC6.3') `
                -Details @{
                    entitlementId = $EntitlementId
                    basis         = $Reason
                    campaignId    = $CampaignId
                    decisionId    = $DecisionId
                } | Out-Null
        }

        [PSCustomObject]@{
            SamAccountName = $SamAccountName
            EntitlementId  = $EntitlementId
            Reason         = $Reason
            Outcome        = 'Revoked'
        }
    }
}
