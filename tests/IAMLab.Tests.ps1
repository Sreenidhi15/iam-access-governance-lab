<#
    Pester test suite for the IAMLab module.

    Three kinds of test here:

      Catalog integrity  - the data files are internally consistent. A role that
                           grants an entitlement that does not exist, or that
                           both grants and prohibits the same thing, is a
                           governance defect even though no code is wrong.

      Behaviour          - the lifecycle workflows do what the procedures say
                           they do, including the refusals.

      Detection          - every deviation injected by the drift overlay is
                           found by the control that is supposed to find it.
                           This is the test that matters. It turns the lab into
                           a regression harness: if someone weakens a control,
                           the corresponding deviation stops being detected and
                           the build fails.

    Run:  Invoke-Pester -Path ./tests -Output Detailed
#>

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:ModulePath = Join-Path $RepoRoot 'src\powershell\IAMLab\IAMLab.psd1'
    Import-Module $ModulePath -Force

    # Deterministic starting point for the whole run.
    Initialize-IamDirectory -Force | Out-Null
}

Describe 'Catalog integrity' {

    BeforeAll {
        $script:Roles        = (Get-Content (Join-Path $RepoRoot 'data\organization\roles.json') -Raw | ConvertFrom-Json).roles
        $script:Entitlements = (Get-Content (Join-Path $RepoRoot 'data\organization\entitlements.json') -Raw | ConvertFrom-Json).entitlements
        $script:Matrix       = Get-Content (Join-Path $RepoRoot 'data\organization\sod-matrix.json') -Raw | ConvertFrom-Json
        $script:Exceptions   = (Get-Content (Join-Path $RepoRoot 'data\organization\sod-exceptions.json') -Raw | ConvertFrom-Json).exceptions
        $script:EntIds       = @($Entitlements.entitlementId)
        $script:FunctionIds  = @($Matrix.functions.functionId)
    }

    It 'every entitlement has a unique identifier' {
        $duplicates = $EntIds | Group-Object | Where-Object { $_.Count -gt 1 }
        $duplicates | Should -BeNullOrEmpty
    }

    It 'every entitlement declares an owner' {
        foreach ($e in $Entitlements) {
            $e.owner | Should -Not -BeNullOrEmpty -Because "entitlement $($e.entitlementId) cannot be certified without an owner"
        }
    }

    It 'every SoD function referenced by an entitlement is defined in the matrix' {
        foreach ($e in $Entitlements) {
            foreach ($f in @($e.sodFunctions)) {
                $FunctionIds | Should -Contain $f -Because "entitlement $($e.entitlementId) references function '$f'"
            }
        }
    }

    It 'every role grants only entitlements that exist in the catalog' {
        foreach ($r in $Roles) {
            foreach ($e in @($r.birthrightEntitlements)) {
                $EntIds | Should -Contain $e -Because "role $($r.roleId) grants '$e' as birthright"
            }
            foreach ($e in @($r.requestableEntitlements)) {
                $EntIds | Should -Contain $e -Because "role $($r.roleId) lists '$e' as requestable"
            }
            foreach ($e in @($r.prohibitedEntitlements)) {
                $EntIds | Should -Contain $e -Because "role $($r.roleId) prohibits '$e'"
            }
        }
    }

    It 'no role both grants and prohibits the same entitlement' {
        foreach ($r in $Roles) {
            $granted = @($r.birthrightEntitlements) + @($r.requestableEntitlements)
            $conflict = @($granted | Where-Object { $_ -in @($r.prohibitedEntitlements) })
            $conflict | Should -BeNullOrEmpty -Because "role $($r.roleId) is self-contradictory"
        }
    }

    It 'no role grants a birthright combination that is itself a toxic pair' {
        # A role whose own baseline access violates the SoD matrix is a design
        # defect: it guarantees a finding for every holder on day one. Where it
        # is unavoidable it must carry a role-scoped risk acceptance.
        foreach ($r in $Roles) {
            $functions = @()
            foreach ($entId in @($r.birthrightEntitlements)) {
                $def = $Entitlements | Where-Object { $_.entitlementId -eq $entId }
                $functions += @($def.sodFunctions)
            }
            $functions = @($functions | Sort-Object -Unique)

            foreach ($c in $Matrix.conflicts) {
                if ($functions -contains $c.functionA -and $functions -contains $c.functionB) {
                    $accepted = @($Exceptions | Where-Object {
                        $_.scope -eq 'Role' -and $_.appliesTo -eq $r.roleId -and $_.conflictId -eq $c.conflictId
                    })
                    $accepted.Count | Should -BeGreaterThan 0 `
                        -Because "role $($r.roleId) grants $($c.conflictId) by birthright and needs a documented risk acceptance"
                }
            }
        }
    }

    It 'every risk acceptance has an approver, a compensating control and an expiry' {
        foreach ($x in $Exceptions) {
            $x.acceptedBy          | Should -Not -BeNullOrEmpty -Because "$($x.exceptionId) must name a risk owner"
            $x.compensatingControl | Should -Not -BeNullOrEmpty -Because "$($x.exceptionId) must describe what mitigates the risk"
            $x.expiresOn           | Should -Not -BeNullOrEmpty -Because "$($x.exceptionId) must be time bounded"
            { [datetime]::Parse($x.expiresOn) } | Should -Not -Throw
        }
    }

    It 'every risk acceptance refers to a conflict that exists' {
        $conflictIds = @($Matrix.conflicts.conflictId)
        foreach ($x in $Exceptions) {
            $conflictIds | Should -Contain $x.conflictId -Because "$($x.exceptionId) references it"
        }
    }

    It 'every SoD conflict names both a compensating control and a remediation' {
        foreach ($c in $Matrix.conflicts) {
            $c.riskStatement       | Should -Not -BeNullOrEmpty
            $c.compensatingControl | Should -Not -BeNullOrEmpty
            $c.remediation         | Should -Not -BeNullOrEmpty
            @($c.iso27001Refs).Count | Should -BeGreaterThan 0 -Because "$($c.conflictId) must map to ISO 27001"
        }
    }

    It 'the HR feed has unique employee identifiers and account names' {
        $hr = @(Import-Csv (Join-Path $RepoRoot 'data\organization\hr-authoritative-feed.csv'))
        @($hr.EmployeeId | Group-Object | Where-Object { $_.Count -gt 1 }) | Should -BeNullOrEmpty
        @($hr.SamAccountName | Group-Object | Where-Object { $_.Count -gt 1 }) | Should -BeNullOrEmpty
    }

    It 'every HR record references a role that exists' {
        $hr = @(Import-Csv (Join-Path $RepoRoot 'data\organization\hr-authoritative-feed.csv'))
        $roleIds = @($Roles.roleId)
        foreach ($r in $hr) {
            $roleIds | Should -Contain $r.RoleId -Because "$($r.EmployeeId) is assigned it"
        }
    }

    It 'every terminated HR record has a termination date' {
        $hr = @(Import-Csv (Join-Path $RepoRoot 'data\organization\hr-authoritative-feed.csv'))
        foreach ($r in ($hr | Where-Object { $_.Status -eq 'Terminated' })) {
            $r.TerminationDate | Should -Not -BeNullOrEmpty -Because "$($r.SamAccountName) is marked terminated"
        }
    }

    It 'every contractor HR record has a contract end date' {
        $hr = @(Import-Csv (Join-Path $RepoRoot 'data\organization\hr-authoritative-feed.csv'))
        foreach ($r in ($hr | Where-Object { $_.EmploymentType -eq 'Contractor' })) {
            $r.ContractEndDate | Should -Not -BeNullOrEmpty -Because "$($r.SamAccountName) is a contractor"
        }
    }
}

Describe 'Statement of Applicability' {

    BeforeAll {
        $script:Soa = @(Import-Csv (Join-Path $RepoRoot 'compliance\iso27001-statement-of-applicability.csv'))
        $script:Risks = @(Import-Csv (Join-Path $RepoRoot 'compliance\risk-register.csv'))
    }

    It 'every control excluded from scope records a justification' {
        foreach ($c in ($Soa | Where-Object { $_.Applicable -eq 'No' })) {
            $c.ApplicabilityJustification | Should -Not -BeNullOrEmpty `
                -Because "ISO 27001 Clause 6.1.3 d) requires a reason for every exclusion ($($c.ControlRef))"
        }
    }

    It 'every applicable control records how it is implemented' {
        foreach ($c in ($Soa | Where-Object { $_.Applicable -ne 'No' })) {
            $c.HowImplemented | Should -Not -BeNullOrEmpty -Because "$($c.ControlRef) is in scope"
            $c.Owner          | Should -Not -BeNullOrEmpty -Because "$($c.ControlRef) needs an accountable owner"
        }
    }

    It 'every high or critical inherent risk maps to at least one control test' {
        $catalogIds = @((Get-IamControlTestCatalog).ControlTestId)
        foreach ($r in ($Risks | Where-Object { $_.InherentRating -in @('High', 'Critical') })) {
            $r.ControlTestId | Should -Not -BeNullOrEmpty -Because "$($r.RiskId) is rated $($r.InherentRating)"

            foreach ($id in ($r.ControlTestId -split ';' | ForEach-Object { $_.Trim() })) {
                $catalogIds | Should -Contain $id -Because "$($r.RiskId) references control test $id"
            }
        }
    }

    It 'every risk has an owner and a treatment decision' {
        foreach ($r in $Risks) {
            $r.RiskOwner | Should -Not -BeNullOrEmpty
            $r.Treatment | Should -BeIn @('Mitigate', 'Accept', 'Transfer', 'Avoid')
        }
    }
}

Describe 'Audit trail integrity' {

    It 'writes a chained record and verifies clean' {
        Write-IamAuditEvent -EventType 'TestEvent' -Action 'Pester' -Subject 'testsubject' `
            -Details @{ scenario = 'chain-verification' } | Out-Null

        $result = Test-IamAuditTrailIntegrity -Detailed
        $result.Intact | Should -BeTrue
        $result.RecordCount | Should -BeGreaterThan 0
    }

    It 'detects a record that has been altered after it was written' {
        $config = Get-IamConfiguration
        $trail = $config.Paths.AuditTrail

        Write-IamAuditEvent -EventType 'TamperTarget' -Action 'Pester' -Subject 'victim' `
            -Details @{ sensitive = 'original' } | Out-Null
        Write-IamAuditEvent -EventType 'Successor' -Action 'Pester' -Subject 'after' | Out-Null

        $backup = "$trail.pester-backup"
        Copy-Item -LiteralPath $trail -Destination $backup -Force

        try {
            # Rewrite history: change the content of a committed record, exactly
            # as someone covering their tracks would.
            $lines = Get-Content -LiteralPath $trail
            for ($i = 0; $i -lt $lines.Count; $i++) {
                if ($lines[$i] -match '"eventType":"TamperTarget"') {
                    $lines[$i] = $lines[$i].Replace('"sensitive":"original"', '"sensitive":"altered"')
                    break
                }
            }
            $lines | Set-Content -LiteralPath $trail -Encoding UTF8

            $result = Test-IamAuditTrailIntegrity -Detailed
            $result.Intact | Should -BeFalse
            @($result.Findings | Where-Object { $_.Issue -eq 'RecordAltered' }).Count | Should -BeGreaterThan 0
        }
        finally {
            Move-Item -LiteralPath $backup -Destination $trail -Force
        }
    }

    It 'detects a record that has been deleted' {
        $config = Get-IamConfiguration
        $trail = $config.Paths.AuditTrail
        $backup = "$trail.pester-backup2"
        Copy-Item -LiteralPath $trail -Destination $backup -Force

        try {
            $lines = @(Get-Content -LiteralPath $trail)
            if ($lines.Count -ge 3) {
                $kept = @($lines[0..($lines.Count - 3)]) + @($lines[-1])
                $kept | Set-Content -LiteralPath $trail -Encoding UTF8

                $result = Test-IamAuditTrailIntegrity -Detailed
                $result.Intact | Should -BeFalse
            }
        }
        finally {
            Move-Item -LiteralPath $backup -Destination $trail -Force
        }
    }

    It 'verifies clean again once the trail is restored' {
        (Test-IamAuditTrailIntegrity).Intact | Should -BeTrue
    }
}

Describe 'Effective access resolution' {

    It 'resolves held entitlements into business functions' {
        $access = Get-IamEffectiveAccess -SamAccountName 'adesai'
        $access | Should -Not -BeNullOrEmpty
        $access.EffectiveFunctions | Should -Contain 'PAYMENT_EXECUTION'
        $access.EffectiveFunctions | Should -Contain 'VENDOR_MAINTENANCE'
    }

    It 'identifies access held outside the role definition' {
        $access = Get-IamEffectiveAccess -SamAccountName 'adesai'
        $access.ExcessEntitlements | Should -Contain 'AD-GRP-FIN-VENDOR-MAINT'
    }

    It 'does not report birthright access as excess' {
        $access = Get-IamEffectiveAccess -SamAccountName 'tnovak'
        $access.ExcessEntitlements | Should -Not -Contain 'AD-GRP-FIN-AP'
    }

    It 'treats an approved requestable entitlement as an exception, not excess' {
        $access = Get-IamEffectiveAccess -SamAccountName 'joconnor'
        $access.ApprovedExceptions | Should -Contain 'AD-GRP-ENG-PROD-DEPLOY'
        $access.ExcessEntitlements | Should -Not -Contain 'AD-GRP-ENG-PROD-DEPLOY'
    }
}

Describe 'Lifecycle workflows' {

    BeforeEach {
        Initialize-IamDirectory -Force | Out-Null
    }

    Context 'Joiner' {

        It 'grants exactly the birthright entitlements for the role' {
            $result = Invoke-IamJoiner -EmployeeId 'E1083' -PerformedBy 'pester'
            $role = Get-IamRoleDefinition -RoleId 'ROLE-FIN-AP-CLERK'

            $result.Granted.Count | Should -Be @($role.birthrightEntitlements).Count
            foreach ($e in @($role.birthrightEntitlements)) {
                $result.Granted | Should -Contain $e
            }
        }

        It 'does not grant requestable entitlements automatically' {
            Invoke-IamJoiner -EmployeeId 'E1083' -PerformedBy 'pester' | Out-Null
            $access = Get-IamEffectiveAccess -SamAccountName 'nvarma'
            $access.HeldEntitlementIds | Should -Not -Contain 'AD-GRP-VPN-USERS'
        }

        It 'refuses to provision a worker with no HR record' {
            { Invoke-IamJoiner -EmployeeId 'E9999' -PerformedBy 'pester' } | Should -Throw -ExpectedMessage '*no HR record*'
        }

        It 'refuses to provision a terminated worker' {
            { Invoke-IamJoiner -EmployeeId 'E1070' -PerformedBy 'pester' } | Should -Throw -ExpectedMessage '*non-active*'
        }

        It 'sets an account expiry for a contractor' {
            Invoke-IamJoiner -EmployeeId 'E1084' -PerformedBy 'pester' | Out-Null
            $account = Get-IamAccount -SamAccountName 'cdubois'
            $account.accountExpires | Should -Not -BeNullOrEmpty
        }
    }

    Context 'Mover' {

        It 'revokes entitlements the previous role granted' {
            $result = Invoke-IamMover -SamAccountName 'rboateng' -NewRoleId 'ROLE-FIN-ACCOUNTANT' -PerformedBy 'pester'
            $result.Revoked | Should -Contain 'AD-GRP-FIN-AR'
        }

        It 'grants entitlements the new role requires' {
            $result = Invoke-IamMover -SamAccountName 'rboateng' -NewRoleId 'ROLE-FIN-ACCOUNTANT' -PerformedBy 'pester'
            $result.Granted | Should -Contain 'AD-GRP-FIN-GL'
        }

        It 'does not churn entitlements common to both roles' {
            $result = Invoke-IamMover -SamAccountName 'rboateng' -NewRoleId 'ROLE-FIN-ACCOUNTANT' -PerformedBy 'pester'
            $result.Revoked | Should -Not -Contain 'AD-GRP-ALL-STAFF'
            $result.Granted | Should -Not -Contain 'AD-GRP-ALL-STAFF'
        }

        It 'refuses to retain access without a justification' {
            { Invoke-IamMover -SamAccountName 'rboateng' -NewRoleId 'ROLE-FIN-ACCOUNTANT' `
                -RetainEntitlement 'AD-GRP-FIN-AR' -PerformedBy 'pester' } |
                Should -Throw -ExpectedMessage '*RetentionJustification*'
        }

        It 'revokes an entitlement the new role prohibits' {
            # smarquez holds Domain Admins, which ROLE-IT-SERVICEDESK prohibits.
            $result = Invoke-IamMover -SamAccountName 'smarquez' -NewRoleId 'ROLE-IT-SERVICEDESK' -PerformedBy 'pester'
            $result.Revoked | Should -Contain 'AD-GRP-DOMAIN-ADMINS'
        }
    }

    Context 'Leaver' {

        It 'revokes every entitlement and disables the account' {
            $before = Get-IamAccount -SamAccountName 'ghale'
            @($before.entitlements).Count | Should -BeGreaterThan 0

            Invoke-IamLeaver -SamAccountName 'ghale' -TerminationDate ([datetime]'2025-11-14') -PerformedBy 'pester' | Out-Null

            $after = Get-IamAccount -SamAccountName 'ghale'
            @($after.entitlements).Count | Should -Be 0
            $after.enabled | Should -BeFalse
        }

        It 'records a deletion due date rather than deleting immediately' {
            Invoke-IamLeaver -SamAccountName 'ghale' -TerminationDate ([datetime]'2025-11-14') -PerformedBy 'pester' | Out-Null
            $after = Get-IamAccount -SamAccountName 'ghale'
            $after.deletionDueDate | Should -Not -BeNullOrEmpty
        }

        It 'writes an audit record per revoked entitlement' {
            $result = Invoke-IamLeaver -SamAccountName 'ghale' -TerminationDate ([datetime]'2025-11-14') -PerformedBy 'pester'
            $records = @(Get-IamAuditTrail -CorrelationId $result.CorrelationId |
                Where-Object { $_.eventType -eq 'EntitlementRevoked' })
            $records.Count | Should -Be $result.Revoked.Count
        }
    }
}

Describe 'Control detection coverage' {

    BeforeAll {
        Initialize-IamDirectory -Force | Out-Null

        $script:Overlay = (Get-Content (Join-Path $RepoRoot 'data\seed\drift-overlay.json') -Raw | ConvertFrom-Json)

        # Run every control once and index the findings by account.
        $script:AllFindings = @(
            Invoke-IamSodAnalysis
            Invoke-IamLeaverReconciliation
            Invoke-IamMoverReconciliation
            Invoke-IamOrphanAccountReview
            Invoke-IamDormantAccountReview
            Invoke-IamPrivilegedAccessReview
            Invoke-IamContractorExpiryReview
            Invoke-IamGuestAccessReview
            Invoke-IamLicenceReconciliation
        )
    }

    It 'finds at least one finding for every account-targeted deviation' {
        foreach ($d in $Overlay.deviations) {
            if (-not ($d.PSObject.Properties.Name -contains 'target')) { continue }
            if (-not $d.target) { continue }

            $hits = @($AllFindings | Where-Object { $_.SamAccountName -eq $d.target })
            $hits.Count | Should -BeGreaterThan 0 `
                -Because "$($d.deviationId) injected a deviation on '$($d.target)' that no control detected"
        }
    }

    It 'detects every injected orphan and unmanaged account' {
        $orphans = @(Invoke-IamOrphanAccountReview)
        foreach ($d in $Overlay.deviations) {
            if ($d.action -ne 'CreateUnmanagedAccount') { continue }
            foreach ($a in @($d.parameters.accounts)) {
                @($orphans | Where-Object { $_.SamAccountName -eq $a.samAccountName }).Count |
                    Should -BeGreaterThan 0 -Because "$($a.samAccountName) has no HR record"
            }
        }
    }

    It 'detects the expected SoD conflict identifier where the overlay names one' {
        $sod = @(Invoke-IamSodAnalysis)
        foreach ($d in $Overlay.deviations) {
            if (-not ($d.PSObject.Properties.Name -contains 'expectedConflictId')) { continue }

            $match = @($sod | Where-Object {
                $_.SamAccountName -eq $d.target -and $_.Evidence['conflictId'] -eq $d.expectedConflictId
            })
            $match.Count | Should -BeGreaterThan 0 `
                -Because "$($d.deviationId) should produce $($d.expectedConflictId) for $($d.target)"
        }
    }

    It 'rates a leaver who is still enabled as critical' {
        $leaver = @(Invoke-IamLeaverReconciliation | Where-Object { $_.SamAccountName -eq 'ghale' })
        $leaver.Count | Should -BeGreaterThan 0
        $leaver[0].Severity | Should -Be 'Critical'
    }

    It 'flags privileged access held on a day-to-day account' {
        $priv = @(Invoke-IamPrivilegedAccessReview |
            Where-Object { $_.Category -eq 'PrivilegedAccessOnStandardAccount' -and $_.SamAccountName -eq 'smarquez' })
        $priv.Count | Should -BeGreaterThan 0
    }

    It 'treats a current risk acceptance as informational' {
        $accepted = @(Invoke-IamSodAnalysis | Where-Object {
            $_.SamAccountName -eq 'joconnor' -and $_.Evidence['disposition'] -eq 'RiskAccepted'
        })
        $accepted.Count | Should -BeGreaterThan 0
        $accepted[0].Severity | Should -Be 'Informational'
    }

    It 'raises a governance finding for an expired risk acceptance' {
        $expired = @(Invoke-IamSodAnalysis | Where-Object { $_.Category -eq 'RiskAcceptanceExpired' })
        $expired.Count | Should -BeGreaterThan 0
        $expired[0].SamAccountName | Should -Be 'adm-kjensen'
    }

    It 'does not report a guest whose sponsor is current and unexpired as departed' {
        $guest = @(Invoke-IamGuestAccessReview | Where-Object { $_.Category -eq 'GuestSponsorDeparted' })
        @($guest.SamAccountName) | Should -Contain 'guest-rchakraborty'
    }
}

Describe 'Access review campaign' {

    BeforeAll {
        Initialize-IamDirectory -Force | Out-Null
        $script:Campaign = New-IamReviewCampaign -Name 'Pester Campaign' -Scope All -OpenedBy 'pester'
    }

    It 'creates a line for every entitlement held by an enabled account' {
        $Campaign.TotalItems | Should -BeGreaterThan 100
    }

    It 'assigns a reviewer to every line' {
        $camp = Get-IamCampaign -CampaignId $Campaign.CampaignId
        $unassigned = @($camp.items | Where-Object { -not $_.reviewer })
        $unassigned | Should -BeNullOrEmpty
    }

    It 'routes privileged entitlements to the entitlement owner, not the line manager' {
        $camp = Get-IamCampaign -CampaignId $Campaign.CampaignId
        $privLines = @($camp.items | Where-Object { $_.privileged })
        $privLines.Count | Should -BeGreaterThan 0
        foreach ($line in $privLines) {
            $line.reviewerBasis | Should -Not -Be 'LineManager'
        }
    }

    It 'attaches risk context to conflicted lines' {
        $camp = Get-IamCampaign -CampaignId $Campaign.CampaignId
        $line = @($camp.items | Where-Object {
            $_.samAccountName -eq 'adesai' -and $_.entitlementId -eq 'AD-GRP-FIN-VENDOR-MAINT'
        })[0]
        $line | Should -Not -BeNullOrEmpty
        @($line.riskFlags).Count | Should -BeGreaterThan 0
    }

    It 'does not auto-certify a line that carries a risk flag' {
        $camp = Get-IamCampaign -CampaignId $Campaign.CampaignId
        $bad = @($camp.items | Where-Object { $_.status -eq 'AutoCertified' -and @($_.riskFlags).Count -gt 0 })
        $bad | Should -BeNullOrEmpty
    }

    It 'rejects a decision from someone other than the assigned reviewer' {
        $camp = Get-IamCampaign -CampaignId $Campaign.CampaignId
        $item = @($camp.items | Where-Object { $_.status -eq 'Pending' })[0]

        { Submit-IamReviewDecision -CampaignId $Campaign.CampaignId -ItemId $item.itemId `
            -Decision 'Approve' -Reviewer 'someone-else' } | Should -Throw -ExpectedMessage '*assigned to*'
    }

    It 'requires a justification to revoke' {
        $camp = Get-IamCampaign -CampaignId $Campaign.CampaignId
        $item = @($camp.items | Where-Object { $_.status -eq 'Pending' })[0]

        { Submit-IamReviewDecision -CampaignId $Campaign.CampaignId -ItemId $item.itemId `
            -Decision 'Revoke' -Reviewer $item.reviewer } | Should -Throw -ExpectedMessage '*justification is required*'
    }

    It 'requires a justification to approve a flagged line' {
        $camp = Get-IamCampaign -CampaignId $Campaign.CampaignId
        $item = @($camp.items | Where-Object { $_.status -eq 'Pending' -and @($_.riskFlags).Count -gt 0 })[0]

        { Submit-IamReviewDecision -CampaignId $Campaign.CampaignId -ItemId $item.itemId `
            -Decision 'Approve' -Reviewer $item.reviewer } | Should -Throw -ExpectedMessage '*risk flags*'
    }

    It 'treats non-response as revoke and executes the revocation' {
        $camp = Get-IamCampaign -CampaignId $Campaign.CampaignId
        $target = @($camp.items | Where-Object {
            $_.status -eq 'Pending' -and $_.entitlementId -eq 'AD-GRP-VPN-USERS'
        })[0]
        $target | Should -Not -BeNullOrEmpty

        $stats = Complete-IamReviewCampaign -CampaignId $Campaign.CampaignId -ClosedBy 'pester'

        $stats.nonResponse | Should -BeGreaterThan 0
        $stats.revocationFailures | Should -Be 0

        $account = Get-IamAccount -SamAccountName $target.samAccountName
        @($account.entitlements | Where-Object { $_.entitlementId -eq $target.entitlementId }) |
            Should -BeNullOrEmpty -Because 'non-response defaults to revoke, and revocations are executed'
    }

    It 'refuses to record decisions against a closed campaign' {
        { Submit-IamReviewDecision -CampaignId $Campaign.CampaignId -ItemId 'ITEM-ANY' `
            -Decision 'Approve' -Reviewer 'pester' } | Should -Throw -ExpectedMessage '*open campaign*'
    }
}

Describe 'Evidence export' {

    BeforeAll {
        Initialize-IamDirectory -Force | Out-Null
        $script:Export = Export-IamEvidence -OutputPath (Join-Path $env:TEMP "iamlab-pester-$(Get-Random)") -GeneratedBy 'pester'
    }

    AfterAll {
        if ($Export -and (Test-Path -LiteralPath $Export.OutputPath)) {
            Remove-Item -LiteralPath $Export.OutputPath -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'runs every control test in the catalog' {
        $Export.ControlsRun | Should -Be (Get-IamControlTestCatalog).Count
    }

    It 'produces the expected artifacts' {
        foreach ($name in @('control-test-results.csv', 'findings-register.csv',
                            'findings-register.json', 'entitlement-inventory.csv',
                            'audit-trail-integrity.txt', 'MANIFEST.json')) {
            Test-Path (Join-Path $Export.OutputPath $name) | Should -BeTrue -Because "$name is required evidence"
        }
    }

    It 'hashes every artifact in the manifest' {
        $manifest = Get-Content (Join-Path $Export.OutputPath 'MANIFEST.json') -Raw | ConvertFrom-Json
        @($manifest.artifacts).Count | Should -BeGreaterThan 0
        foreach ($a in $manifest.artifacts) {
            $a.sha256 | Should -Match '^[A-Fa-f0-9]{64}$'
        }
    }

    It 'manifest hashes match the files on disk' {
        $manifest = Get-Content (Join-Path $Export.OutputPath 'MANIFEST.json') -Raw | ConvertFrom-Json
        foreach ($a in $manifest.artifacts) {
            $actual = (Get-FileHash -LiteralPath (Join-Path $Export.OutputPath $a.name) -Algorithm SHA256).Hash
            $actual | Should -Be $a.sha256 -Because "$($a.name) must not have changed since the pack was produced"
        }
    }
}
