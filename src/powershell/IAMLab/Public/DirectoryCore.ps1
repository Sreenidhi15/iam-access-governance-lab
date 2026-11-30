<#
    Directory core: building the simulated directory, and reading effective access.
#>

function Get-IamDeterministicOffset {
    <#
        .SYNOPSIS
            Stable pseudo-random integer derived from a string.
        .DESCRIPTION
            Used for last-logon and password-age jitter. Deterministic on
            purpose: Get-Random would make every rebuild of the lab produce
            different findings, which would make the committed evidence
            unreproducible and the Pester tests flaky.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Seed,
        [Parameter(Mandatory)][int]$Modulus
    )

    $sum = 0
    foreach ($c in $Seed.ToCharArray()) { $sum += [int][char]$c }
    return ($sum % $Modulus)
}

function Initialize-IamDirectory {
    <#
        .SYNOPSIS
            Builds the simulated directory from the HR feed, the role catalog
            and the drift overlay.
        .DESCRIPTION
            Produces state/directory.json in three passes:

              1. Baseline  - every HR record provisioned exactly as the role
                             catalog says it should be. This is the directory as
                             it would look if every control had always worked.
              2. Drift     - the documented deviations in data/seed/drift-overlay.json
                             are applied. This is the directory as it actually looks.
              3. Attest    - the resulting state is hashed and recorded in the
                             audit trail so later runs can prove which baseline
                             the findings were produced from.

            Separating 1 from 2 is what makes the lab a test harness rather than
            a fixture: the detection scripts are measured by whether they find
            what pass 2 injected.
        .PARAMETER Force
            Overwrite an existing directory state file.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [switch]$Force,
        [switch]$SkipDrift
    )

    $config = Get-IamConfiguration
    $referenceDate = Get-IamReferenceDate

    if ((Test-Path -LiteralPath $config.Paths.DirectoryState) -and -not $Force) {
        throw "IAMLab: $($config.Paths.DirectoryState) already exists. Use -Force to rebuild it. Rebuilding discards any lifecycle changes made since it was created."
    }

    if (-not (Test-Path -LiteralPath $config.Paths.HrFeed)) {
        throw "IAMLab: HR authoritative feed not found at $($config.Paths.HrFeed)"
    }

    Write-Verbose 'IAMLab: pass 1 - building clean baseline from HR feed and role catalog'

    $hrRecords = @(Import-Csv -LiteralPath $config.Paths.HrFeed)
    $employeeIndex = @{}
    foreach ($r in $hrRecords) { $employeeIndex[$r.EmployeeId] = $r }

    $accounts = New-Object System.Collections.Generic.List[object]

    foreach ($hr in $hrRecords) {
        # Future-dated hires are not provisioned by the baseline. They exist in
        # the HR feed because that is where the joiner workflow reads from, and
        # provisioning them early would create accounts with standing access
        # before the person is entitled to it.
        if ($hr.HireDate -and ([datetime]::Parse($hr.HireDate) -gt $referenceDate)) {
            Write-Verbose "IAMLab: skipping future hire $($hr.SamAccountName) (starts $($hr.HireDate))"
            continue
        }

        $role = Get-IamRoleDefinition -RoleId $hr.RoleId

        $isTerminated = ($hr.Status -eq 'Terminated')
        $grantDate = if ($hr.RoleChangeDate) { $hr.RoleChangeDate } else { $hr.HireDate }

        $entitlements = New-Object System.Collections.Generic.List[object]

        if (-not $isTerminated) {
            foreach ($entId in @($role.birthrightEntitlements)) {
                $entitlements.Add([PSCustomObject]@{
                    entitlementId = $entId
                    grantedOn     = $grantDate
                    grantedBy     = 'automation:joiner-workflow'
                    source        = 'Birthright'
                    ticket        = $null
                    approvedBy    = $null
                })
            }
        }
        else {
            # Deprovisioned: baseline retains only the all-staff group, which is
            # what a correctly executed leaver workflow leaves behind before the
            # account is deleted at the end of the retention period.
            $entitlements.Add([PSCustomObject]@{
                entitlementId = 'AD-GRP-ALL-STAFF'
                grantedOn     = $hr.HireDate
                grantedBy     = 'automation:joiner-workflow'
                source        = 'Birthright'
                ticket        = $null
                approvedBy    = $null
            })
        }

        $manager = $null
        if ($hr.ManagerEmployeeId -and $employeeIndex.ContainsKey($hr.ManagerEmployeeId)) {
            $manager = $employeeIndex[$hr.ManagerEmployeeId].SamAccountName
        }

        $disabledOn = $null
        if ($isTerminated -and $hr.TerminationDate) {
            $disabledOn = ([datetime]::Parse($hr.TerminationDate)).AddDays(1).ToString('yyyy-MM-dd')
        }

        # Deterministic recency: active accounts have logged on within the last
        # three weeks, terminated accounts not since their termination.
        $lastLogon = if ($isTerminated) {
            $hr.TerminationDate
        } else {
            $referenceDate.AddDays(-1 * (Get-IamDeterministicOffset -Seed $hr.SamAccountName -Modulus 21)).ToString('yyyy-MM-dd')
        }

        $accountExpires = $null
        if ($hr.EmploymentType -eq 'Contractor' -and $hr.ContractEndDate) {
            $accountExpires = $hr.ContractEndDate
        }

        $accountObject = [PSCustomObject]@{
            samAccountName        = $hr.SamAccountName
            displayName           = "$($hr.FirstName) $($hr.LastName)"
            givenName             = $hr.FirstName
            surname               = $hr.LastName
            userPrincipalName     = $hr.UserPrincipalName
            employeeId            = $hr.EmployeeId
            department            = $hr.Department
            jobTitle              = $hr.JobTitle
            roleId                = $hr.RoleId
            priorRoleId           = $(if ($hr.PriorRoleId) { $hr.PriorRoleId } else { $null })
            managerSamAccountName = $manager
            employmentType        = $hr.EmploymentType
            accountType           = 'User'
            enabled               = (-not $isTerminated)
            whenCreated           = $hr.HireDate
            lastLogonDate         = $lastLogon
            accountExpires        = $accountExpires
            passwordLastSet       = $referenceDate.AddDays(-1 * (30 + (Get-IamDeterministicOffset -Seed "pw$($hr.SamAccountName)" -Modulus 120))).ToString('yyyy-MM-dd')
            disabledOn            = $disabledOn
            terminationDate       = $(if ($hr.TerminationDate) { $hr.TerminationDate } else { $null })
            hrStatus              = $hr.Status
            contractEndDate       = $(if ($hr.ContractEndDate) { $hr.ContractEndDate } else { $null })
            sponsor               = $null
            sponsorshipEnd        = $null
            linkedUserAccount     = $null
            entitlements          = $entitlements.ToArray()
        }

        $accounts.Add($accountObject)
    }

    $baselineCount = $accounts.Count
    Write-Verbose "IAMLab: baseline built with $baselineCount accounts"

    $state = [PSCustomObject]@{
        metadata = [PSCustomObject]@{
            generatedUtc     = (Get-Date).ToUniversalTime().ToString('o')
            lastModifiedUtc  = (Get-Date).ToUniversalTime().ToString('o')
            asOfDate         = $referenceDate.ToString('yyyy-MM-dd')
            provider         = $config.provider
            domain           = $config.onPremDomain
            baselineAccounts = $baselineCount
            driftApplied     = (-not $SkipDrift)
            sourceFeed       = 'data/organization/hr-authoritative-feed.csv'
        }
        accounts = $accounts.ToArray()
    }

    if (-not $SkipDrift) {
        Write-Verbose 'IAMLab: pass 2 - applying drift overlay'
        $state = Add-IamDirectoryDrift -State $state
    }

    if ($PSCmdlet.ShouldProcess($config.Paths.DirectoryState, 'Write directory state')) {
        $stateDir = Split-Path -Path $config.Paths.DirectoryState -Parent
        if (-not (Test-Path -LiteralPath $stateDir)) {
            New-Item -ItemType Directory -Path $stateDir -Force | Out-Null
        }

        $state | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $config.Paths.DirectoryState -Encoding UTF8
        $script:IamDirectoryState = $state

        $stateHash = (Get-FileHash -LiteralPath $config.Paths.DirectoryState -Algorithm SHA256).Hash

        Write-IamAuditEvent -EventType 'DirectoryBaselineCreated' `
            -Action 'Initialize-IamDirectory' `
            -Outcome 'Success' `
            -ControlReferences @('AC-2', 'A.5.16', 'CC6.2') `
            -Details @{
                accountCount  = @($state.accounts).Count
                driftApplied  = (-not $SkipDrift)
                asOfDate      = $referenceDate.ToString('yyyy-MM-dd')
                stateSha256   = $stateHash
            } | Out-Null

        Write-Verbose "IAMLab: directory state written, SHA256 $stateHash"
    }

    return [PSCustomObject]@{
        AccountCount = @($state.accounts).Count
        BaselineOnly = $baselineCount
        DriftApplied = (-not $SkipDrift)
        Path         = $config.Paths.DirectoryState
        AsOfDate     = $referenceDate.ToString('yyyy-MM-dd')
    }
}

function Add-IamDirectoryDrift {
    <#
        .SYNOPSIS
            Applies the documented deviations from the drift overlay.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$State
    )

    $overlay = Get-IamCatalog -Name 'DriftOverlay'
    $accounts = New-Object System.Collections.Generic.List[object]
    foreach ($a in @($State.accounts)) { $accounts.Add($a) }

    function Get-Account([string]$name) {
        return $accounts | Where-Object { $_.samAccountName -eq $name } | Select-Object -First 1
    }

    function Add-Entitlement($account, [string]$entId, [string]$source, $parameters) {
        $existing = @($account.entitlements) | Where-Object { $_.entitlementId -eq $entId }
        if ($existing) { return }

        $account.entitlements = @($account.entitlements) + [PSCustomObject]@{
            entitlementId = $entId
            grantedOn     = (Get-IamPropertyOrDefault -InputObject $parameters -Name 'grantedOn')
            grantedBy     = (Get-IamPropertyOrDefault -InputObject $parameters -Name 'grantedBy')
            source        = $source
            ticket        = (Get-IamPropertyOrDefault -InputObject $parameters -Name 'ticket')
            approvedBy    = (Get-IamPropertyOrDefault -InputObject $parameters -Name 'approvedBy')
        }
    }

    foreach ($d in $overlay.deviations) {
        $parameters = Get-IamPropertyOrDefault -InputObject $d -Name 'parameters'
        $target = Get-IamPropertyOrDefault -InputObject $d -Name 'target'

        switch ($d.action) {

            'LeaveAccountEnabled' {
                $acct = Get-Account $target
                if (-not $acct) { Write-Warning "IAMLab drift $($d.deviationId): target '$target' not found"; break }

                $acct.enabled = $true
                $acct.disabledOn = $null

                # Restore the entitlements the leaver workflow should have removed.
                $role = Get-IamRoleDefinition -RoleId $acct.roleId
                foreach ($e in @($role.birthrightEntitlements)) {
                    Add-Entitlement $acct $e 'Birthright' $null
                }
            }

            'SetDisabledDate' {
                $acct = Get-Account $target
                if ($acct) { $acct.disabledOn = $parameters.disabledOn }
            }

            'RetainEntitlementsAfterDisable' {
                $acct = Get-Account $target
                if ($acct) {
                    foreach ($e in @($parameters.entitlements)) { Add-Entitlement $acct $e 'OrphanedGrant' $parameters }
                }
            }

            'GrantEntitlement' {
                $acct = Get-Account $target
                if (-not $acct) { Write-Warning "IAMLab drift $($d.deviationId): target '$target' not found"; break }

                foreach ($e in @($parameters.entitlements)) { Add-Entitlement $acct $e 'Requested' $parameters }

                $toRemove = Get-IamPropertyOrDefault -InputObject $parameters -Name 'removeEntitlements'
                if ($toRemove) {
                    $acct.entitlements = @(@($acct.entitlements) | Where-Object { $_.entitlementId -notin @($toRemove) })
                }
            }

            'RetainPriorRoleEntitlements' {
                $acct = Get-Account $target
                if ($acct) {
                    foreach ($e in @($parameters.entitlements)) { Add-Entitlement $acct $e 'MoverResidual' $parameters }
                }
            }

            'ClearAccountExpiry' {
                $acct = Get-Account $target
                if ($acct) { $acct.accountExpires = $null }
            }

            'SetLastLogon' {
                $acct = Get-Account $target
                if ($acct) { $acct.lastLogonDate = $parameters.lastLogonDate }
            }

            { $_ -in @('CreateUnmanagedAccount', 'CreateGuestAccounts', 'CreateAdminAccounts') } {
                foreach ($a in @($parameters.accounts)) {
                    $entitlements = @()
                    foreach ($e in @($a.entitlements)) {
                        $entitlements += [PSCustomObject]@{
                            entitlementId = $e
                            grantedOn     = (Get-IamPropertyOrDefault -InputObject $a -Name 'whenCreated')
                            grantedBy     = $null
                            source        = 'Directory'
                            ticket        = $null
                            approvedBy    = $null
                        }
                    }

                    $accounts.Add([PSCustomObject]@{
                        samAccountName        = $a.samAccountName
                        displayName           = $a.displayName
                        givenName             = $null
                        surname               = $null
                        userPrincipalName     = (Get-IamPropertyOrDefault -InputObject $a -Name 'upn' -Default "$($a.samAccountName)@cyberlab.local")
                        employeeId            = $null
                        department            = $null
                        jobTitle              = $null
                        roleId                = $null
                        priorRoleId           = $null
                        managerSamAccountName = $null
                        employmentType        = $null
                        accountType           = $a.accountType
                        enabled               = [bool]$a.enabled
                        whenCreated           = $a.whenCreated
                        lastLogonDate         = $a.lastLogonDate
                        accountExpires        = $null
                        passwordLastSet       = (Get-IamPropertyOrDefault -InputObject $a -Name 'passwordLastSet')
                        disabledOn            = $null
                        terminationDate       = $null
                        hrStatus              = $null
                        contractEndDate       = $null
                        sponsor               = (Get-IamPropertyOrDefault -InputObject $a -Name 'sponsor')
                        sponsorshipEnd        = (Get-IamPropertyOrDefault -InputObject $a -Name 'sponsorshipEnd')
                        linkedUserAccount     = (Get-IamPropertyOrDefault -InputObject $a -Name 'linkedUserAccount')
                        entitlements          = @($entitlements)
                    })
                }
            }

            default {
                Write-Warning "IAMLab: unknown drift action '$($d.action)' in $($d.deviationId); skipped."
            }
        }
    }

    $State.accounts = $accounts.ToArray()
    return $State
}

function Get-IamAccount {
    <#
        .SYNOPSIS
            Returns directory accounts from the configured provider.
        .PARAMETER SamAccountName
            A single account to return.
        .PARAMETER AccountType
            Filter to User, Admin, Service or Guest accounts.
        .PARAMETER EnabledOnly
            Exclude disabled accounts.
    #>
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline, Position = 0)]
        [string]$SamAccountName,

        [ValidateSet('User', 'Admin', 'Service', 'Guest')]
        [string[]]$AccountType,

        [switch]$EnabledOnly,

        [string]$Department
    )

    process {
        if ($SamAccountName) {
            return Get-IamDirectoryAccount -SamAccountName $SamAccountName
        }

        $accounts = @(Get-IamDirectoryAccountList)

        if ($AccountType)  { $accounts = $accounts | Where-Object { $_.accountType -in $AccountType } }
        if ($EnabledOnly)  { $accounts = $accounts | Where-Object { $_.enabled } }
        if ($Department)   { $accounts = $accounts | Where-Object { $_.department -eq $Department } }

        return @($accounts)
    }
}

function Get-IamEffectiveAccess {
    <#
        .SYNOPSIS
            Resolves what an account can actually do, and how that compares to
            what its role says it should be able to do.
        .DESCRIPTION
            Returns, for each account:

              HeldEntitlements     - resolved catalog entries actually held
              EffectiveFunctions   - the distinct business functions those confer
              ExpectedEntitlements - the role's birthright set
              ExcessEntitlements   - held but not granted by the role and not
                                     evidenced by an approved request
              MissingEntitlements  - the role grants it, the account lacks it
              UnmanagedEntitlements- held, but absent from the catalog

            The distinction between held entitlements and effective functions is
            the whole basis of SoD analysis. Two people can hold completely
            different entitlements and still have the same toxic combination of
            functions.
    #>
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline, Position = 0)]
        [string]$SamAccountName,

        [switch]$IncludeDisabled
    )

    begin {
        $catalog = (Get-IamCatalog -Name 'Entitlements').entitlements
        $catalogIndex = @{}
        foreach ($e in $catalog) { $catalogIndex[$e.entitlementId] = $e }
    }

    process {
        $accounts = if ($SamAccountName) {
            @(Get-IamDirectoryAccount -SamAccountName $SamAccountName)
        } else {
            @(Get-IamDirectoryAccountList)
        }

        if (-not $IncludeDisabled) {
            $accounts = @($accounts | Where-Object { $_.enabled })
        }

        foreach ($account in $accounts) {
            if (-not $account) { continue }

            $held = New-Object System.Collections.Generic.List[object]
            $unmanaged = New-Object System.Collections.Generic.List[string]
            $functions = New-Object System.Collections.Generic.List[string]
            $privileged = New-Object System.Collections.Generic.List[string]

            foreach ($grant in @($account.entitlements)) {
                $id = $grant.entitlementId

                if (-not $catalogIndex.ContainsKey($id)) {
                    $unmanaged.Add($id)
                    continue
                }

                $definition = $catalogIndex[$id]
                $held.Add([PSCustomObject]@{
                    EntitlementId = $id
                    DisplayName   = $definition.displayName
                    System        = $definition.system
                    Type          = $definition.type
                    RiskLevel     = $definition.riskLevel
                    Owner         = $definition.owner
                    Privileged    = [bool](Get-IamPropertyOrDefault -InputObject $definition -Name 'privileged' -Default $false)
                    SodFunctions  = @($definition.sodFunctions)
                    GrantedOn     = $grant.grantedOn
                    GrantedBy     = $grant.grantedBy
                    Source        = $grant.source
                    Ticket        = $grant.ticket
                    ApprovedBy    = $grant.approvedBy
                })

                foreach ($f in @($definition.sodFunctions)) {
                    if ($functions -notcontains $f) { $functions.Add($f) }
                }

                if ((Get-IamPropertyOrDefault -InputObject $definition -Name 'privileged' -Default $false)) {
                    $privileged.Add($id)
                }
            }

            $expected = @()
            $requestable = @()
            $prohibited = @()
            if ($account.roleId) {
                $role = Get-IamRoleDefinition -RoleId $account.roleId
                $expected = @($role.birthrightEntitlements)
                $requestable = @(Get-IamPropertyOrDefault -InputObject $role -Name 'requestableEntitlements' -Default @())
                $prohibited = @(Get-IamPropertyOrDefault -InputObject $role -Name 'prohibitedEntitlements' -Default @())
            }

            $heldIds = @($held | ForEach-Object { $_.EntitlementId })

            # Excess = held, not birthright. Entitlements that are requestable
            # for the role AND carry an approval record are reported separately,
            # because "approved exception" and "nobody knows why they have this"
            # are different findings with different remediation.
            $excess = @()
            $approvedExceptions = @()
            foreach ($h in $held) {
                if ($h.EntitlementId -in $expected) { continue }
                if ($h.EntitlementId -in $requestable -and $h.ApprovedBy) {
                    $approvedExceptions += $h.EntitlementId
                } else {
                    $excess += $h.EntitlementId
                }
            }

            $missing = @($expected | Where-Object { $_ -notin $heldIds })
            $prohibitedHeld = @($heldIds | Where-Object { $_ -in $prohibited })

            [PSCustomObject]@{
                SamAccountName        = $account.samAccountName
                DisplayName           = $account.displayName
                Department            = $account.department
                JobTitle              = $account.jobTitle
                RoleId                = $account.roleId
                AccountType           = $account.accountType
                Enabled               = $account.enabled
                Manager               = $account.managerSamAccountName
                EmploymentType        = $account.employmentType
                LastLogonDate         = $account.lastLogonDate
                HeldEntitlements      = $held.ToArray()
                HeldEntitlementIds    = @($heldIds)
                EffectiveFunctions    = $functions.ToArray()
                PrivilegedEntitlements= $privileged.ToArray()
                ExpectedEntitlements  = @($expected)
                ExcessEntitlements    = @($excess)
                ApprovedExceptions    = @($approvedExceptions)
                MissingEntitlements   = @($missing)
                ProhibitedHeld        = @($prohibitedHeld)
                UnmanagedEntitlements = $unmanaged.ToArray()
            }
        }
    }
}
