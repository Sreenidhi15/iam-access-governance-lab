<#
    Governance control tests.

    Each function here is a detective control. They share a finding shape so
    that results can be aggregated into one register, sorted by severity and
    mapped to framework controls without per-check special cases.

    A note on severity. Severity reflects the risk if the finding is real, not
    the certainty that it is. A dormant account that turns out to belong to
    someone on parental leave was still correctly raised; the review exists to
    force the decision, not to pre-empt it.
#>

function New-IamFinding {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Category,
        [Parameter(Mandatory)][ValidateSet('Critical', 'High', 'Medium', 'Low', 'Informational')][string]$Severity,
        [Parameter(Mandatory)][string]$Summary,
        [string]$SamAccountName,
        [string]$DisplayName,
        [string]$Department,
        [string]$EntitlementId,
        [hashtable]$Evidence = @{},
        [string]$Recommendation,
        [string[]]$ControlReferences = @(),
        [string]$DeviationId,
        [string]$Owner
    )

    $seed = "$Category|$SamAccountName|$EntitlementId|$Summary"
    $shortHash = (Get-IamStringHash -Value $seed).Substring(0, 8).ToUpperInvariant()

    [PSCustomObject]@{
        FindingId         = "FND-$shortHash"
        Category          = $Category
        Severity          = $Severity
        SamAccountName    = $SamAccountName
        DisplayName       = $DisplayName
        Department        = $Department
        EntitlementId     = $EntitlementId
        Summary           = $Summary
        Evidence          = $Evidence
        Recommendation    = $Recommendation
        ControlReferences = @($ControlReferences)
        Owner             = $Owner
        DetectedOn        = (Get-IamReferenceDate).ToString('yyyy-MM-dd')
        RelatedDeviation  = $DeviationId
    }
}

function Get-IamSeverityRank {
    [CmdletBinding()]
    param([string]$Severity)

    switch ($Severity) {
        'Critical'      { return 0 }
        'High'          { return 1 }
        'Medium'        { return 2 }
        'Low'           { return 3 }
        default         { return 4 }
    }
}

function Invoke-IamSodAnalysis {
    <#
        .SYNOPSIS
            Detects segregation of duties conflicts across effective access.
        .DESCRIPTION
            Evaluates every enabled account against the conflict matrix. The
            analysis works on effective business functions rather than on
            entitlement names, so a conflict is detected regardless of which
            combination of groups, roles or app assignments produced it.

            Accounts flagged here are not necessarily wrong. A conflict with a
            documented, tested compensating control and a recorded risk
            acceptance is a managed exception. A conflict nobody knew about is
            a control failure. The report distinguishes them by whether the
            grant carries an approval record.

            ISO/IEC 27001:2022  A.5.3, A.5.15, A.8.2
            NIST SP 800-53 r5   AC-5, AC-6
            SOC 2 TSC           CC6.1, CC6.3
    #>
    [CmdletBinding()]
    param(
        [switch]$IncludeDisabled,
        [switch]$IncludeServiceAccounts
    )

    $matrix = Get-IamCatalog -Name 'SodMatrix'
    $exceptions = @((Get-IamCatalog -Name 'SodExceptions').exceptions)
    $referenceDate = Get-IamReferenceDate
    $findings = New-Object System.Collections.Generic.List[object]

    $accessSet = @(Get-IamEffectiveAccess -IncludeDisabled:$IncludeDisabled)

    if (-not $IncludeServiceAccounts) {
        $accessSet = @($accessSet | Where-Object { $_.AccountType -ne 'Service' })
    }

    foreach ($access in $accessSet) {
        $functions = @($access.EffectiveFunctions)
        if ($functions.Count -lt 2) { continue }

        foreach ($conflict in $matrix.conflicts) {
            if ($functions -notcontains $conflict.functionA) { continue }
            if ($functions -notcontains $conflict.functionB) { continue }

            # Identify which held entitlements produced each side of the
            # conflict, because the remediation is always "remove one of these
            # specific things", never "resolve the conflict".
            $sideA = @($access.HeldEntitlements | Where-Object { $_.SodFunctions -contains $conflict.functionA })
            $sideB = @($access.HeldEntitlements | Where-Object { $_.SodFunctions -contains $conflict.functionB })

            $allInvolved = @($sideA) + @($sideB)
            $hasApproval = @($allInvolved | Where-Object { $_.ApprovedBy }).Count -gt 0

            # Consult the risk acceptance register. An acceptance can be scoped
            # to the individual account or to the role, the latter covering
            # conflicts that are intrinsic to a job function rather than the
            # result of accumulation.
            $acceptance = @($exceptions | Where-Object {
                $_.conflictId -eq $conflict.conflictId -and (
                    ($_.scope -eq 'Account' -and $_.appliesTo -eq $access.SamAccountName) -or
                    ($_.scope -eq 'Role'    -and $_.appliesTo -eq $access.RoleId)
                )
            }) | Select-Object -First 1

            $acceptanceExpired = $false
            $daysExpired = 0
            if ($acceptance) {
                $expiry = [datetime]::Parse($acceptance.expiresOn)
                if ($referenceDate -gt $expiry) {
                    $acceptanceExpired = $true
                    $daysExpired = [int]($referenceDate - $expiry).TotalDays
                }
            }

            $severity = $conflict.severity

            if ($acceptance -and -not $acceptanceExpired) {
                $disposition = 'RiskAccepted'
                $severity = 'Informational'
            }
            elseif ($acceptance -and $acceptanceExpired) {
                $disposition = 'RiskAcceptanceExpired'
                # Severity reverts to the conflict's own rating. A lapsed
                # acceptance leaves the organisation carrying the original risk
                # with no current approval behind it.
            }
            elseif ($hasApproval) {
                $disposition = 'ApprovedException'
                if ($severity -eq 'Critical') { $severity = 'High' }
            }
            else {
                $disposition = 'UnapprovedConflict'
            }

            # A lapsed acceptance is a governance finding in its own right,
            # separate from the access conflict it was covering.
            if ($acceptanceExpired) {
                $findings.Add((New-IamFinding `
                    -Category 'RiskAcceptanceExpired' `
                    -Severity 'High' `
                    -SamAccountName $access.SamAccountName `
                    -DisplayName $access.DisplayName `
                    -Department $access.Department `
                    -Summary "Risk acceptance $($acceptance.exceptionId) for $($conflict.conflictId) expired $daysExpired days ago and has not been renewed" `
                    -Recommendation 'Either renew the acceptance with a current review of whether the compensating control is still operating effectively, or remediate the underlying conflict. Access currently operates on a lapsed approval.' `
                    -ControlReferences @('CA-5', 'RA-3', 'A.5.3', 'Clause 8.3', 'CC3.2') `
                    -Evidence @{
                        exceptionId         = $acceptance.exceptionId
                        conflictId          = $conflict.conflictId
                        acceptedBy          = $acceptance.acceptedBy
                        acceptedOn          = $acceptance.acceptedOn
                        expiresOn           = $acceptance.expiresOn
                        daysExpired         = $daysExpired
                        compensatingControl = $acceptance.compensatingControl
                        residualRisk        = $acceptance.residualRisk
                    }))
            }

            $findings.Add((New-IamFinding `
                -Category 'SegregationOfDuties' `
                -Severity $severity `
                -SamAccountName $access.SamAccountName `
                -DisplayName $access.DisplayName `
                -Department $access.Department `
                -Summary "$($conflict.conflictId): holds both $($conflict.functionA) and $($conflict.functionB)" `
                -Recommendation $conflict.remediation `
                -ControlReferences (@($conflict.iso27001Refs) + @($conflict.nistRefs) + @($conflict.soc2Refs)) `
                -Evidence @{
                    conflictId           = $conflict.conflictId
                    functionA            = $conflict.functionA
                    functionB            = $conflict.functionB
                    entitlementsSideA    = @($sideA | ForEach-Object { $_.EntitlementId })
                    entitlementsSideB    = @($sideB | ForEach-Object { $_.EntitlementId })
                    riskStatement        = $conflict.riskStatement
                    compensatingControl  = $conflict.compensatingControl
                    disposition          = $disposition
                    grantSources         = @($allInvolved | ForEach-Object { "$($_.EntitlementId):$($_.Source)" })
                    approvalPresent      = $hasApproval
                    roleId               = $access.RoleId
                    acceptanceId         = $(if ($acceptance) { $acceptance.exceptionId } else { $null })
                    acceptanceExpiresOn  = $(if ($acceptance) { $acceptance.expiresOn } else { $null })
                    acceptanceExpired    = $acceptanceExpired
                }))
        }
    }

    return @($findings | Sort-Object @{ Expression = { Get-IamSeverityRank $_.Severity } }, SamAccountName)
}

function Invoke-IamOrphanAccountReview {
    <#
        .SYNOPSIS
            Finds directory accounts with no corresponding HR record.
        .DESCRIPTION
            Reconciles the directory against the authoritative HR feed. Three
            distinct cases come out of this, and conflating them produces a
            report nobody can act on:

              Orphaned user    - a person-shaped account with no HR record
              Service account  - non-human, legitimate, but needs a named owner
              Unknown          - neither, which is the most urgent case

            Service accounts are reported rather than suppressed. They are
            frequently the most privileged identities in the estate and the
            least reviewed, precisely because they have no manager to certify
            them.

            ISO/IEC 27001:2022  A.5.16, A.8.2
            NIST SP 800-53 r5   AC-2, IA-4
            SOC 2 TSC           CC6.2
    #>
    [CmdletBinding()]
    param()

    $config = Get-IamConfiguration
    $referenceDate = Get-IamReferenceDate
    $findings = New-Object System.Collections.Generic.List[object]

    $hrIds = @{}
    foreach ($r in @(Import-Csv -LiteralPath $config.Paths.HrFeed)) {
        $hrIds[$r.SamAccountName] = $r
    }

    foreach ($account in @(Get-IamDirectoryAccountList)) {
        if ($hrIds.ContainsKey($account.samAccountName)) { continue }

        $accountType = Get-IamPropertyOrDefault -InputObject $account -Name 'accountType' -Default 'User'
        $linked = Get-IamPropertyOrDefault -InputObject $account -Name 'linkedUserAccount'

        # An admin account linked to a known employee is the intended pattern,
        # not an orphan.
        if ($accountType -eq 'Admin' -and $linked -and $hrIds.ContainsKey($linked)) { continue }

        # Guests are reviewed by the guest access control, not here.
        if ($accountType -eq 'Guest') { continue }

        $privilegedHeld = @()
        foreach ($g in @($account.entitlements)) {
            $def = Get-IamEntitlement -EntitlementId $g.entitlementId
            if ($def -and (Get-IamPropertyOrDefault -InputObject $def -Name 'privileged' -Default $false)) {
                $privilegedHeld += $g.entitlementId
            }
        }

        $severity = 'High'
        $category = 'OrphanAccount'
        $recommendation = 'Confirm whether the account is still required. If it is, assign a named owner and bring it under the review programme. If not, disable it and delete after the retention period.'

        if ($accountType -eq 'Service') {
            $category = 'UnownedServiceAccount'
            $severity = if ($privilegedHeld.Count -gt 0) { 'High' } else { 'Medium' }
            $recommendation = 'Assign a named technical owner and a business owner, register the account in the entitlement catalog, and bring its credential rotation under policy. Service accounts without an owner cannot be certified during a review.'
        }

        if ($privilegedHeld.Count -gt 0 -and $accountType -ne 'Service') {
            $severity = 'Critical'
            $recommendation = 'Disable immediately pending investigation. An account with privileged access and no accountable owner is an unmonitored path to full administrative control.'
        }

        $ageDays = $null
        if ($account.whenCreated) {
            $ageDays = [int]($referenceDate - [datetime]::Parse($account.whenCreated)).TotalDays
        }

        $staleDays = $null
        if ($account.lastLogonDate) {
            $staleDays = [int]($referenceDate - [datetime]::Parse($account.lastLogonDate)).TotalDays
        }

        $evidence = @{
            accountType        = $accountType
            enabled            = $account.enabled
            createdOn          = $account.whenCreated
            accountAgeDays     = $ageDays
            lastLogonDate      = $account.lastLogonDate
            daysSinceLastLogon = $staleDays
            entitlementsHeld   = @(@($account.entitlements) | ForEach-Object { $_.entitlementId })
            privilegedHeld     = @($privilegedHeld)
        }

        if ($accountType -eq 'Service' -and $account.passwordLastSet) {
            $pwAge = [int]($referenceDate - [datetime]::Parse($account.passwordLastSet)).TotalDays
            $evidence['passwordAgeDays'] = $pwAge
            $maxAge = [int]$config.controlThresholds.serviceAccountPasswordMaxAgeDays
            if ($pwAge -gt $maxAge) {
                $evidence['passwordPolicyBreach'] = "Password is $pwAge days old against a maximum of $maxAge."
                if ($severity -eq 'Medium') { $severity = 'High' }
            }
        }

        $findings.Add((New-IamFinding `
            -Category $category `
            -Severity $severity `
            -SamAccountName $account.samAccountName `
            -DisplayName $account.displayName `
            -Summary "Directory account '$($account.samAccountName)' has no record in the HR authoritative feed" `
            -Recommendation $recommendation `
            -ControlReferences @('AC-2', 'IA-4', 'A.5.16', 'A.8.2', 'CC6.2') `
            -Evidence $evidence))
    }

    return @($findings | Sort-Object @{ Expression = { Get-IamSeverityRank $_.Severity } }, SamAccountName)
}

function Invoke-IamDormantAccountReview {
    <#
        .SYNOPSIS
            Finds enabled accounts with no recent sign-in activity.
        .DESCRIPTION
            Privileged accounts use a shorter threshold than standard accounts,
            on the reasoning that an administrative account nobody is using is
            both more dangerous and less likely to be missed if suspended.

            ISO/IEC 27001:2022  A.5.16
            NIST SP 800-53 r5   AC-2(3)
    #>
    [CmdletBinding()]
    param(
        [int]$ThresholdDays,
        [int]$PrivilegedThresholdDays
    )

    $config = Get-IamConfiguration
    $referenceDate = Get-IamReferenceDate

    $standard = if ($PSBoundParameters.ContainsKey('ThresholdDays')) { $ThresholdDays } else { [int]$config.controlThresholds.dormantAccountDays }
    $privThreshold = if ($PSBoundParameters.ContainsKey('PrivilegedThresholdDays')) { $PrivilegedThresholdDays } else { [int]$config.controlThresholds.dormantPrivilegedAccountDays }

    $findings = New-Object System.Collections.Generic.List[object]

    foreach ($account in @(Get-IamDirectoryAccountList | Where-Object { $_.enabled })) {

        $isPrivileged = $false
        foreach ($g in @($account.entitlements)) {
            $def = Get-IamEntitlement -EntitlementId $g.entitlementId
            if ($def -and (Get-IamPropertyOrDefault -InputObject $def -Name 'privileged' -Default $false)) {
                $isPrivileged = $true
                break
            }
        }

        $threshold = if ($isPrivileged) { $privThreshold } else { $standard }

        if (-not $account.lastLogonDate) {
            # Never signed in. A provisioned account that was never used is
            # either a failed onboarding or an account created for someone who
            # never arrived.
            $ageDays = if ($account.whenCreated) { [int]($referenceDate - [datetime]::Parse($account.whenCreated)).TotalDays } else { $null }
            if ($null -ne $ageDays -and $ageDays -gt 30) {
                $findings.Add((New-IamFinding `
                    -Category 'NeverUsedAccount' `
                    -Severity $(if ($isPrivileged) { 'High' } else { 'Medium' }) `
                    -SamAccountName $account.samAccountName `
                    -DisplayName $account.displayName `
                    -Department $account.department `
                    -Summary "Account created $ageDays days ago has never been used to sign in" `
                    -Recommendation 'Confirm with the hiring manager whether the person joined. If not, disable and delete the account; a provisioned account for someone who never arrived is unmonitored standing access.' `
                    -ControlReferences @('AC-2(3)', 'A.5.16') `
                    -Evidence @{ createdOn = $account.whenCreated; accountAgeDays = $ageDays; privileged = $isPrivileged }))
            }
            continue
        }

        $idleDays = [int]($referenceDate - [datetime]::Parse($account.lastLogonDate)).TotalDays
        if ($idleDays -le $threshold) { continue }

        $severity = if ($isPrivileged) { 'High' } elseif ($idleDays -gt ($standard * 2)) { 'High' } else { 'Medium' }

        $findings.Add((New-IamFinding `
            -Category 'DormantAccount' `
            -Severity $severity `
            -SamAccountName $account.samAccountName `
            -DisplayName $account.displayName `
            -Department $account.department `
            -Summary "Enabled account has not signed in for $idleDays days (threshold $threshold)" `
            -Recommendation 'Confirm with the line manager whether the account is still required. Suspend if the absence is temporary and known; deprovision if the worker has in fact left.' `
            -ControlReferences @('AC-2(3)', 'A.5.16') `
            -Evidence @{
                lastLogonDate   = $account.lastLogonDate
                daysSinceLogon  = $idleDays
                thresholdDays   = $threshold
                privileged      = $isPrivileged
                accountType     = $account.accountType
                entitlementCount= @($account.entitlements).Count
            }))
    }

    return @($findings | Sort-Object @{ Expression = { Get-IamSeverityRank $_.Severity } }, @{ Expression = { $_.Evidence['daysSinceLogon'] }; Descending = $true })
}

function Invoke-IamPrivilegedAccessReview {
    <#
        .SYNOPSIS
            Reviews who holds privileged entitlements and whether they hold them
            correctly.
        .DESCRIPTION
            Tests four things:

              1. Privileged access held on a day-to-day account rather than a
                 dedicated administrative account.
              2. Privileged roles exceeding their maximum holder count.
              3. Privileged entitlements that the holder's role does not permit.
              4. Standing assignment of roles the catalog marks PIM-eligible-only.

            Test 1 is the one that matters most in practice: a Domain Admin who
            reads email on the same account has made every phishing message a
            potential domain compromise.

            ISO/IEC 27001:2022  A.8.2
            NIST SP 800-53 r5   AC-6(5), AC-6(7)
            SOC 2 TSC           CC6.1
    #>
    [CmdletBinding()]
    param()

    $config = Get-IamConfiguration
    $findings = New-Object System.Collections.Generic.List[object]

    $privilegedEntitlements = @((Get-IamCatalog -Name 'Entitlements').entitlements |
        Where-Object { Get-IamPropertyOrDefault -InputObject $_ -Name 'privileged' -Default $false })

    $accounts = @(Get-IamDirectoryAccountList | Where-Object { $_.enabled })
    $holderCount = @{}

    foreach ($account in $accounts) {
        $accountType = Get-IamPropertyOrDefault -InputObject $account -Name 'accountType' -Default 'User'

        foreach ($grant in @($account.entitlements)) {
            $def = $privilegedEntitlements | Where-Object { $_.entitlementId -eq $grant.entitlementId } | Select-Object -First 1
            if (-not $def) { continue }

            if (-not $holderCount.ContainsKey($def.entitlementId)) { $holderCount[$def.entitlementId] = @() }
            $holderCount[$def.entitlementId] += $account.samAccountName

            # Test 1: separate admin account required but not used
            $needsSeparate = [bool](Get-IamPropertyOrDefault -InputObject $def -Name 'requiresSeparateAdminAccount' -Default $false)
            if ($needsSeparate -and $accountType -notin @('Admin', 'Service')) {
                $findings.Add((New-IamFinding `
                    -Category 'PrivilegedAccessOnStandardAccount' `
                    -Severity 'Critical' `
                    -SamAccountName $account.samAccountName `
                    -DisplayName $account.displayName `
                    -Department $account.department `
                    -EntitlementId $def.entitlementId `
                    -Summary "'$($def.displayName)' is held on a day-to-day user account" `
                    -Recommendation "Create a dedicated administrative account (adm-$($account.samAccountName)), move the entitlement to it, and remove it from the standard account. The standard account is used for mail and web browsing, so any compromise of it currently grants $($def.displayName)." `
                    -ControlReferences @('AC-6(5)', 'A.8.2', 'CC6.1') `
                    -Owner $def.owner `
                    -Evidence @{
                        accountType   = $accountType
                        entitlement   = $def.displayName
                        riskLevel     = $def.riskLevel
                        grantedOn     = $grant.grantedOn
                        grantSource   = $grant.source
                        roleId        = $account.roleId
                    }))
            }

            # Test 3: privileged entitlement outside the role's permitted set
            if ($account.roleId) {
                $role = Get-IamRoleDefinition -RoleId $account.roleId
                $permitted = @($role.birthrightEntitlements) + @(Get-IamPropertyOrDefault -InputObject $role -Name 'requestableEntitlements' -Default @())
                $prohibited = @(Get-IamPropertyOrDefault -InputObject $role -Name 'prohibitedEntitlements' -Default @())

                if ($def.entitlementId -in $prohibited) {
                    $findings.Add((New-IamFinding `
                        -Category 'ProhibitedPrivilegedAccess' `
                        -Severity 'Critical' `
                        -SamAccountName $account.samAccountName `
                        -DisplayName $account.displayName `
                        -Department $account.department `
                        -EntitlementId $def.entitlementId `
                        -Summary "Role '$($account.roleId)' explicitly prohibits '$($def.displayName)', which the account holds" `
                        -Recommendation 'Revoke immediately. A prohibited entitlement was granted outside the role model, which means the provisioning control was bypassed.' `
                        -ControlReferences @('AC-6', 'A.8.2', 'CC6.1') `
                        -Owner $def.owner `
                        -Evidence @{ roleId = $account.roleId; grantSource = $grant.source; grantedBy = $grant.grantedBy; ticket = $grant.ticket }))
                }
                elseif ($def.entitlementId -notin $permitted -and $accountType -ne 'Admin') {
                    $findings.Add((New-IamFinding `
                        -Category 'UnexpectedPrivilegedAccess' `
                        -Severity 'High' `
                        -SamAccountName $account.samAccountName `
                        -DisplayName $account.displayName `
                        -Department $account.department `
                        -EntitlementId $def.entitlementId `
                        -Summary "'$($def.displayName)' is not part of role '$($account.roleId)'" `
                        -Recommendation 'Obtain the business justification and an owner approval, or revoke.' `
                        -ControlReferences @('AC-6', 'A.5.15', 'A.8.2') `
                        -Owner $def.owner `
                        -Evidence @{ roleId = $account.roleId; grantSource = $grant.source; ticket = $grant.ticket }))
                }
            }

            # Test 4: standing assignment where PIM eligibility is mandated
            if ((Get-IamPropertyOrDefault -InputObject $def -Name 'pimEligibleOnly' -Default $false)) {
                $findings.Add((New-IamFinding `
                    -Category 'StandingPrivilegedAssignment' `
                    -Severity 'High' `
                    -SamAccountName $account.samAccountName `
                    -DisplayName $account.displayName `
                    -EntitlementId $def.entitlementId `
                    -Summary "'$($def.displayName)' is permanently assigned where the catalog mandates PIM-eligible activation" `
                    -Recommendation 'Convert the permanent assignment to an eligible assignment in Privileged Identity Management, with approval and justification required at activation and a maximum activation duration.' `
                    -ControlReferences @('AC-6(7)', 'A.8.2', 'CC6.1') `
                    -Owner $def.owner `
                    -Evidence @{ accountType = $accountType; assignmentType = 'Permanent' }))
            }
        }
    }

    # Test 2: holder count ceilings
    $ceilings = $config.controlThresholds.privilegedRoleMaxHolders
    foreach ($prop in $ceilings.PSObject.Properties) {
        $entId = $prop.Name
        $max = [int]$prop.Value
        $holders = @()
        if ($holderCount.ContainsKey($entId)) { $holders = @($holderCount[$entId] | Sort-Object -Unique) }

        if ($holders.Count -gt $max) {
            $def = Get-IamEntitlement -EntitlementId $entId
            $findings.Add((New-IamFinding `
                -Category 'PrivilegedRoleOverPopulated' `
                -Severity 'High' `
                -EntitlementId $entId `
                -Summary "'$($def.displayName)' has $($holders.Count) holders against a maximum of $max" `
                -Recommendation 'Reduce to the approved ceiling. Identify holders whose duties no longer require the role and revoke, retaining break-glass accounts that are documented, monitored and credential-vaulted.' `
                -ControlReferences @('AC-6', 'AC-6(5)', 'A.8.2') `
                -Owner $def.owner `
                -Evidence @{ holders = $holders; holderCount = $holders.Count; maximum = $max }))
        }
    }

    return @($findings | Sort-Object @{ Expression = { Get-IamSeverityRank $_.Severity } }, SamAccountName)
}

function Invoke-IamLeaverReconciliation {
    <#
        .SYNOPSIS
            Reconciles terminated HR records against directory account state.
        .DESCRIPTION
            Two failure modes, both reported:

              Not disabled    - the worker has left and the account still works
              Disabled late   - the account was disabled, but outside the SLA

            The second is the one organisations forget to measure, and it is the
            one an auditor tests. A control that operates but misses its SLA is
            a control operating ineffectively, which is a qualified opinion
            rather than a clean one.

            ISO/IEC 27001:2022  A.5.18
            NIST SP 800-53 r5   AC-2(3), PS-4
            SOC 2 TSC           CC6.2
    #>
    [CmdletBinding()]
    param()

    $config = Get-IamConfiguration
    $referenceDate = Get-IamReferenceDate
    $slaDays = [int]$config.controlThresholds.leaverDisableSlaBusinessDays
    $findings = New-Object System.Collections.Generic.List[object]

    $hr = @(Import-Csv -LiteralPath $config.Paths.HrFeed | Where-Object { $_.Status -eq 'Terminated' })

    foreach ($record in $hr) {
        $account = Get-IamDirectoryAccount -SamAccountName $record.SamAccountName
        if (-not $account) { continue }

        $terminationDate = [datetime]::Parse($record.TerminationDate)
        $daysSince = [int]($referenceDate - $terminationDate).TotalDays

        if ($account.enabled) {
            $heldIds = @(@($account.entitlements) | ForEach-Object { $_.entitlementId })

            $severity = 'Critical'
            if ($daysSince -le 7) { $severity = 'High' }

            $findings.Add((New-IamFinding `
                -Category 'LeaverNotDeprovisioned' `
                -Severity $severity `
                -SamAccountName $account.samAccountName `
                -DisplayName $account.displayName `
                -Department $record.Department `
                -Summary "Terminated $daysSince days ago, account still enabled with $($heldIds.Count) entitlement(s)" `
                -Recommendation 'Disable the account and revoke all entitlements immediately. Then investigate why the termination did not trigger deprovisioning: if the HR feed carried the termination correctly, the automation or the handoff to it has failed, and every other leaver since is suspect.' `
                -ControlReferences @('AC-2(3)', 'PS-4', 'A.5.18', 'CC6.2') `
                -Evidence @{
                    terminationDate    = $record.TerminationDate
                    daysSinceTermination = $daysSince
                    entitlementsHeld   = $heldIds
                    lastLogonDate      = $account.lastLogonDate
                    postTerminationLogon = $(
                        if ($account.lastLogonDate) {
                            ([datetime]::Parse($account.lastLogonDate) -gt $terminationDate)
                        } else { $false }
                    )
                    employmentType     = $record.EmploymentType
                }))
        }
        else {
            $disabledOn = Get-IamPropertyOrDefault -InputObject $account -Name 'disabledOn'
            if (-not $disabledOn) { continue }

            $elapsed = [int](([datetime]::Parse($disabledOn)) - $terminationDate).TotalDays
            if ($elapsed -gt $slaDays) {
                $findings.Add((New-IamFinding `
                    -Category 'LeaverSlaBreach' `
                    -Severity $(if ($elapsed -gt 7) { 'High' } else { 'Medium' }) `
                    -SamAccountName $account.samAccountName `
                    -DisplayName $account.displayName `
                    -Department $record.Department `
                    -Summary "Account disabled $elapsed days after termination, against an SLA of $slaDays day(s)" `
                    -Recommendation 'Record as a control exception for the period. Review whether the deprovisioning queue is worked on non-business days, since terminations effective on a Friday are the common cause.' `
                    -ControlReferences @('AC-2(3)', 'A.5.18', 'CC6.2') `
                    -Evidence @{
                        terminationDate = $record.TerminationDate
                        disabledOn      = $disabledOn
                        elapsedDays     = $elapsed
                        slaDays         = $slaDays
                    }))
            }
        }
    }

    return @($findings | Sort-Object @{ Expression = { Get-IamSeverityRank $_.Severity } })
}

function Invoke-IamMoverReconciliation {
    <#
        .SYNOPSIS
            Finds access retained from a previous role after an internal move.
        .DESCRIPTION
            Compares current effective access against the current role's
            definition, and attributes the excess to the prior role where the HR
            feed records one. Privilege accumulation across moves is the single
            largest source of excess access in most organisations, and unlike a
            bad grant it leaves no suspicious audit entry: every individual step
            was legitimate.

            ISO/IEC 27001:2022  A.5.18, A.5.15
            NIST SP 800-53 r5   AC-2, AC-6
    #>
    [CmdletBinding()]
    param()

    $findings = New-Object System.Collections.Generic.List[object]

    foreach ($access in @(Get-IamEffectiveAccess)) {
        if ($access.ExcessEntitlements.Count -eq 0) { continue }

        # Only role-bearing accounts are in scope. An account with no role has
        # no baseline to compare against, so every entitlement would appear
        # excessive. Those accounts are not ignored: orphans, service accounts,
        # admin accounts and guests are each covered by a dedicated control that
        # evaluates them against the right criterion. Reporting them here as
        # well would inflate the register with duplicates and bury the genuine
        # mover findings, which is how review fatigue starts.
        if (-not $access.RoleId) { continue }
        if ($access.AccountType -in @('Admin', 'Service', 'Guest')) { continue }

        $account = Get-IamDirectoryAccount -SamAccountName $access.SamAccountName
        $priorRoleId = Get-IamPropertyOrDefault -InputObject $account -Name 'priorRoleId'

        $priorBirthright = @()
        if ($priorRoleId) {
            $priorRole = Get-IamRoleDefinition -RoleId $priorRoleId
            $priorBirthright = @($priorRole.birthrightEntitlements)
        }

        foreach ($entId in $access.ExcessEntitlements) {
            $def = Get-IamEntitlement -EntitlementId $entId
            if (-not $def) { continue }

            $attributable = ($entId -in $priorBirthright)

            $severity = switch ($def.riskLevel) {
                'Critical' { 'Critical' }
                'High'     { 'High' }
                'Medium'   { 'Medium' }
                default    { 'Low' }
            }

            $grant = @($access.HeldEntitlements | Where-Object { $_.EntitlementId -eq $entId }) | Select-Object -First 1

            $category = if ($attributable) { 'MoverResidualAccess' } else { 'EntitlementOutsideRole' }
            $summary = if ($attributable) {
                "Retained '$($def.displayName)' from previous role '$priorRoleId' after moving to '$($access.RoleId)'"
            } else {
                "Holds '$($def.displayName)', which role '$($access.RoleId)' does not grant and no approval record covers"
            }

            $findings.Add((New-IamFinding `
                -Category $category `
                -Severity $severity `
                -SamAccountName $access.SamAccountName `
                -DisplayName $access.DisplayName `
                -Department $access.Department `
                -EntitlementId $entId `
                -Summary $summary `
                -Recommendation $(if ($attributable) {
                    "Revoke. The mover workflow should have removed this when the role changed; confirm whether the omission was systemic by checking other movers from '$priorRoleId'."
                } else {
                    'Obtain a business justification and owner approval, or revoke. Access with no role basis and no approval record cannot be certified.'
                }) `
                -ControlReferences @('AC-2', 'AC-6', 'A.5.15', 'A.5.18') `
                -Owner $def.owner `
                -Evidence @{
                    currentRole      = $access.RoleId
                    priorRole        = $priorRoleId
                    attributable     = $attributable
                    riskLevel        = $def.riskLevel
                    sodFunctions     = @($def.sodFunctions)
                    grantSource      = $(if ($grant) { $grant.Source } else { $null })
                    grantedOn        = $(if ($grant) { $grant.GrantedOn } else { $null })
                    ticket           = $(if ($grant) { $grant.Ticket } else { $null })
                }))
        }
    }

    return @($findings | Sort-Object @{ Expression = { Get-IamSeverityRank $_.Severity } }, SamAccountName)
}

function Invoke-IamContractorExpiryReview {
    <#
        .SYNOPSIS
            Checks contractor accounts for missing or elapsed expiry dates.
        .DESCRIPTION
            ISO/IEC 27001:2022  A.5.18, A.5.19 (supplier relationships)
            NIST SP 800-53 r5   AC-2(2)
    #>
    [CmdletBinding()]
    param()

    $config = Get-IamConfiguration
    $referenceDate = Get-IamReferenceDate
    $findings = New-Object System.Collections.Generic.List[object]

    foreach ($account in @(Get-IamDirectoryAccountList | Where-Object { $_.enabled })) {
        $employmentType = Get-IamPropertyOrDefault -InputObject $account -Name 'employmentType'
        if ($employmentType -ne 'Contractor') { continue }

        $expires = Get-IamPropertyOrDefault -InputObject $account -Name 'accountExpires'
        $contractEnd = Get-IamPropertyOrDefault -InputObject $account -Name 'contractEndDate'

        if (-not $expires) {
            $overdue = $null
            if ($contractEnd) { $overdue = [int]($referenceDate - [datetime]::Parse($contractEnd)).TotalDays }

            $severity = if ($null -ne $overdue -and $overdue -gt 0) { 'Critical' } else { 'High' }

            $findings.Add((New-IamFinding `
                -Category 'ContractorWithoutExpiry' `
                -Severity $severity `
                -SamAccountName $account.samAccountName `
                -DisplayName $account.displayName `
                -Department $account.department `
                -Summary $(if ($null -ne $overdue -and $overdue -gt 0) {
                    "Contractor account has no expiry date and the contract ended $overdue days ago"
                } else {
                    'Contractor account has no expiry date set'
                }) `
                -Recommendation 'Set the account expiry to the contract end date. The role catalog mandates bounded lifetimes for contractors precisely so that access ends without anyone having to remember to end it.' `
                -ControlReferences @('AC-2(2)', 'A.5.18', 'A.5.19', 'CC6.2') `
                -Evidence @{
                    contractEndDate  = $contractEnd
                    accountExpires   = $null
                    daysPastContract = $overdue
                    entitlementsHeld = @(@($account.entitlements) | ForEach-Object { $_.entitlementId })
                    lastLogonDate    = $account.lastLogonDate
                }))
            continue
        }

        $expiryDate = [datetime]::Parse($expires)
        $daysPast = [int]($referenceDate - $expiryDate).TotalDays

        if ($daysPast -gt 0) {
            $findings.Add((New-IamFinding `
                -Category 'ContractorExpiryElapsed' `
                -Severity 'High' `
                -SamAccountName $account.samAccountName `
                -DisplayName $account.displayName `
                -Summary "Contractor account expiry elapsed $daysPast days ago but the account is still enabled" `
                -Recommendation 'Confirm whether the engagement was extended. If so, update the HR record and re-set the expiry; if not, deprovision.' `
                -ControlReferences @('AC-2(2)', 'A.5.18') `
                -Evidence @{ accountExpires = $expires; daysPastExpiry = $daysPast }))
        }
        elseif ($daysPast -ge -14) {
            $findings.Add((New-IamFinding `
                -Category 'ContractorExpiringSoon' `
                -Severity 'Informational' `
                -SamAccountName $account.samAccountName `
                -DisplayName $account.displayName `
                -Summary "Contractor account expires in $([Math]::Abs($daysPast)) days" `
                -Recommendation 'Confirm with the engaging manager whether an extension is required, so that access does not lapse unexpectedly or get extended without review.' `
                -ControlReferences @('AC-2(2)', 'A.5.19') `
                -Evidence @{ accountExpires = $expires; daysUntilExpiry = [Math]::Abs($daysPast) }))
        }
    }

    return @($findings | Sort-Object @{ Expression = { Get-IamSeverityRank $_.Severity } })
}

function Invoke-IamGuestAccessReview {
    <#
        .SYNOPSIS
            Reviews external B2B guest accounts and their sponsorship.
        .DESCRIPTION
            Guest access is granted by an internal sponsor and should expire
            with the sponsorship. Two failure modes are tested: sponsorship that
            has elapsed, and sponsorship held by someone who has themselves left
            - the second being worse, because there is then nobody to certify
            the access during a review and it tends to persist indefinitely.

            ISO/IEC 27001:2022  A.5.16, A.5.19
            NIST SP 800-53 r5   AC-2
            SOC 2 TSC           CC6.2
    #>
    [CmdletBinding()]
    param()

    $config = Get-IamConfiguration
    $referenceDate = Get-IamReferenceDate
    $findings = New-Object System.Collections.Generic.List[object]

    $hrIndex = @{}
    foreach ($r in @(Import-Csv -LiteralPath $config.Paths.HrFeed)) { $hrIndex[$r.SamAccountName] = $r }

    foreach ($account in @(Get-IamDirectoryAccountList | Where-Object { $_.accountType -eq 'Guest' -and $_.enabled })) {

        $sponsor = Get-IamPropertyOrDefault -InputObject $account -Name 'sponsor'
        $sponsorshipEnd = Get-IamPropertyOrDefault -InputObject $account -Name 'sponsorshipEnd'
        $heldIds = @(@($account.entitlements) | ForEach-Object { $_.entitlementId })

        # Sponsor has left the organisation
        if ($sponsor -and $hrIndex.ContainsKey($sponsor) -and $hrIndex[$sponsor].Status -eq 'Terminated') {
            $findings.Add((New-IamFinding `
                -Category 'GuestSponsorDeparted' `
                -Severity 'High' `
                -SamAccountName $account.samAccountName `
                -DisplayName $account.displayName `
                -Summary "External guest is sponsored by '$sponsor', who left the organisation on $($hrIndex[$sponsor].TerminationDate)" `
                -Recommendation 'Reassign to a current sponsor who will certify the access, or revoke. Guest access with a departed sponsor has no accountable owner and will not be certified by any reviewer.' `
                -ControlReferences @('AC-2', 'A.5.16', 'A.5.19', 'CC6.2') `
                -Evidence @{
                    sponsor              = $sponsor
                    sponsorStatus        = 'Terminated'
                    sponsorTerminationDate = $hrIndex[$sponsor].TerminationDate
                    entitlementsHeld     = $heldIds
                    lastLogonDate        = $account.lastLogonDate
                    upn                  = $account.userPrincipalName
                }))
        }
        elseif (-not $sponsor) {
            $findings.Add((New-IamFinding `
                -Category 'GuestWithoutSponsor' `
                -Severity 'High' `
                -SamAccountName $account.samAccountName `
                -DisplayName $account.displayName `
                -Summary 'External guest account has no recorded internal sponsor' `
                -Recommendation 'Identify and record a sponsor, or revoke the access.' `
                -ControlReferences @('AC-2', 'A.5.19') `
                -Evidence @{ entitlementsHeld = $heldIds; upn = $account.userPrincipalName }))
        }

        # Sponsorship period elapsed
        if ($sponsorshipEnd) {
            $daysPast = [int]($referenceDate - [datetime]::Parse($sponsorshipEnd)).TotalDays
            if ($daysPast -gt 0) {
                $findings.Add((New-IamFinding `
                    -Category 'GuestSponsorshipExpired' `
                    -Severity $(if ($daysPast -gt 90) { 'High' } else { 'Medium' }) `
                    -SamAccountName $account.samAccountName `
                    -DisplayName $account.displayName `
                    -Summary "Guest sponsorship expired $daysPast days ago but access remains active" `
                    -Recommendation 'Revoke the guest access. If the engagement continues, the sponsor should re-invite with a new bounded sponsorship period rather than extending indefinitely.' `
                    -ControlReferences @('AC-2', 'A.5.16', 'A.5.19', 'CC6.2') `
                    -Evidence @{
                        sponsorshipEnd   = $sponsorshipEnd
                        daysPastExpiry   = $daysPast
                        sponsor          = $sponsor
                        entitlementsHeld = $heldIds
                        lastLogonDate    = $account.lastLogonDate
                    }))
            }
        }
    }

    return @($findings | Sort-Object @{ Expression = { Get-IamSeverityRank $_.Severity } })
}

function Invoke-IamLicenceReconciliation {
    <#
        .SYNOPSIS
            Reconciles assigned licences against role entitlement and account state.
        .DESCRIPTION
            Reports licences held by disabled accounts, and licences above the
            tier the role grants. This is the control that pays for the
            programme: it produces a monetary number, which is what gets an
            identity governance initiative funded after the first audit finding
            stops being fresh.
    #>
    [CmdletBinding()]
    param()

    $findings = New-Object System.Collections.Generic.List[object]

    $licenceEntitlements = @((Get-IamCatalog -Name 'Entitlements').entitlements |
        Where-Object { $_.type -eq 'LicenceAssignment' })

    foreach ($account in @(Get-IamDirectoryAccountList)) {
        $held = @(@($account.entitlements) | Where-Object { $_.entitlementId -in @($licenceEntitlements.entitlementId) })
        if ($held.Count -eq 0) { continue }

        foreach ($grant in $held) {
            $def = $licenceEntitlements | Where-Object { $_.entitlementId -eq $grant.entitlementId } | Select-Object -First 1
            $monthlyCost = [double](Get-IamPropertyOrDefault -InputObject $def -Name 'monthlyCostUsd' -Default 0)

            if (-not $account.enabled) {
                $findings.Add((New-IamFinding `
                    -Category 'LicenceOnDisabledAccount' `
                    -Severity 'Medium' `
                    -SamAccountName $account.samAccountName `
                    -DisplayName $account.displayName `
                    -EntitlementId $def.entitlementId `
                    -Summary "Disabled account still holds a $($def.displayName) licence" `
                    -Recommendation 'Reclaim the licence. Disabling an account does not release its licence; the mailbox remains and the cost continues. Convert to a shared mailbox if the data must be retained.' `
                    -ControlReferences @('A.5.18', 'CC6.2') `
                    -Evidence @{
                        licence          = $def.displayName
                        monthlyCostUsd   = $monthlyCost
                        annualWasteUsd   = [Math]::Round($monthlyCost * 12, 2)
                        accountDisabledOn= (Get-IamPropertyOrDefault -InputObject $account -Name 'disabledOn')
                        terminationDate  = (Get-IamPropertyOrDefault -InputObject $account -Name 'terminationDate')
                    }))
                continue
            }

            if ($account.roleId) {
                $role = Get-IamRoleDefinition -RoleId $account.roleId
                $permitted = @($role.birthrightEntitlements) + @(Get-IamPropertyOrDefault -InputObject $role -Name 'requestableEntitlements' -Default @())

                if ($def.entitlementId -notin $permitted) {
                    $entitledLicence = @($licenceEntitlements | Where-Object { $_.entitlementId -in $permitted }) | Select-Object -First 1
                    $entitledCost = if ($entitledLicence) { [double](Get-IamPropertyOrDefault -InputObject $entitledLicence -Name 'monthlyCostUsd' -Default 0) } else { 0 }
                    $delta = [Math]::Round($monthlyCost - $entitledCost, 2)

                    $findings.Add((New-IamFinding `
                        -Category 'LicenceOverAssignment' `
                        -Severity 'Low' `
                        -SamAccountName $account.samAccountName `
                        -DisplayName $account.displayName `
                        -Department $account.department `
                        -EntitlementId $def.entitlementId `
                        -Summary "Holds $($def.displayName) where role '$($account.roleId)' entitles $(if ($entitledLicence) { $entitledLicence.displayName } else { 'no licence' })" `
                        -Recommendation 'Downgrade to the entitled tier, or record an approved exception. Assign licences through group-based licensing so that the role model, not a manual assignment, determines the tier.' `
                        -ControlReferences @('AC-6', 'A.5.15') `
                        -Evidence @{
                            heldLicence      = $def.displayName
                            entitledLicence  = $(if ($entitledLicence) { $entitledLicence.displayName } else { $null })
                            monthlyDeltaUsd  = $delta
                            annualDeltaUsd   = [Math]::Round($delta * 12, 2)
                            grantSource      = $grant.source
                        }))
                }
            }
        }
    }

    return @($findings | Sort-Object @{ Expression = { Get-IamSeverityRank $_.Severity } })
}
