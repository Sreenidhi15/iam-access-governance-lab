<#
    Reporting and evidence export.

    Produces the artifacts an auditor asks for, with an integrity manifest so
    that what was produced can be shown not to have changed since.

    The guiding idea: evidence is not a report that says a control works. It is
    the output of the control operating, captured at a known point in time,
    attributable to a named operator, and tamper-evident. A PDF saying "we
    review access quarterly" is an assertion. A campaign record showing 181
    lines, who reviewed each one, what they decided, and which revocations
    executed, is evidence.
#>

function Get-IamControlTestCatalog {
    <#
        .SYNOPSIS
            The control tests this module implements, and what they map to.
        .DESCRIPTION
            Single source of truth for which function evidences which control.
            The compliance matrix in docs is generated from this, so the mapping
            cannot drift away from the code the way a hand-maintained
            spreadsheet does.
    #>
    [CmdletBinding()]
    param()

    @(
        [PSCustomObject]@{
            ControlTestId = 'CT-01'
            Name          = 'Segregation of duties conflict detection'
            Function      = 'Invoke-IamSodAnalysis'
            Frequency     = 'Quarterly'
            Iso27001      = @('A.5.3', 'A.5.15', 'A.8.2')
            Nist80053     = @('AC-5', 'AC-6')
            Soc2          = @('CC6.1', 'CC6.3')
            Objective     = 'No individual holds a combination of entitlements that would allow them to execute and conceal a transaction without independent check.'
        },
        [PSCustomObject]@{
            ControlTestId = 'CT-02'
            Name          = 'Leaver deprovisioning reconciliation'
            Function      = 'Invoke-IamLeaverReconciliation'
            Frequency     = 'Daily'
            Iso27001      = @('A.5.18')
            Nist80053     = @('AC-2(3)', 'PS-4')
            Soc2          = @('CC6.2')
            Objective     = 'Access is removed within one business day of termination, and no terminated worker retains an enabled account.'
        },
        [PSCustomObject]@{
            ControlTestId = 'CT-03'
            Name          = 'Mover residual access detection'
            Function      = 'Invoke-IamMoverReconciliation'
            Frequency     = 'Monthly'
            Iso27001      = @('A.5.15', 'A.5.18')
            Nist80053     = @('AC-2', 'AC-6')
            Soc2          = @('CC6.3')
            Objective     = 'Access granted for a previous role is removed when the role changes; no account holds entitlements outside its current role without an approval record.'
        },
        [PSCustomObject]@{
            ControlTestId = 'CT-04'
            Name          = 'Orphan and unowned account detection'
            Function      = 'Invoke-IamOrphanAccountReview'
            Frequency     = 'Monthly'
            Iso27001      = @('A.5.16', 'A.8.2')
            Nist80053     = @('AC-2', 'IA-4')
            Soc2          = @('CC6.2')
            Objective     = 'Every directory account reconciles to an authoritative record and has an accountable owner.'
        },
        [PSCustomObject]@{
            ControlTestId = 'CT-05'
            Name          = 'Dormant account detection'
            Function      = 'Invoke-IamDormantAccountReview'
            Frequency     = 'Monthly'
            Iso27001      = @('A.5.16')
            Nist80053     = @('AC-2(3)')
            Soc2          = @('CC6.2')
            Objective     = 'Enabled accounts that are not in use are identified and dispositioned rather than left as standing attack surface.'
        },
        [PSCustomObject]@{
            ControlTestId = 'CT-06'
            Name          = 'Privileged access review'
            Function      = 'Invoke-IamPrivilegedAccessReview'
            Frequency     = 'Monthly'
            Iso27001      = @('A.8.2')
            Nist80053     = @('AC-6(5)', 'AC-6(7)')
            Soc2          = @('CC6.1')
            Objective     = 'Privileged access is held on dedicated administrative accounts, within approved holder limits, and activated just in time where required.'
        },
        [PSCustomObject]@{
            ControlTestId = 'CT-07'
            Name          = 'Contractor account expiry'
            Function      = 'Invoke-IamContractorExpiryReview'
            Frequency     = 'Weekly'
            Iso27001      = @('A.5.18', 'A.5.19')
            Nist80053     = @('AC-2(2)')
            Soc2          = @('CC6.2')
            Objective     = 'Non-employee accounts have a bounded lifetime that does not exceed the engagement.'
        },
        [PSCustomObject]@{
            ControlTestId = 'CT-08'
            Name          = 'External guest access review'
            Function      = 'Invoke-IamGuestAccessReview'
            Frequency     = 'Quarterly'
            Iso27001      = @('A.5.16', 'A.5.19')
            Nist80053     = @('AC-2')
            Soc2          = @('CC6.2')
            Objective     = 'External access is sponsored by a current employee and expires with the sponsorship.'
        },
        [PSCustomObject]@{
            ControlTestId = 'CT-09'
            Name          = 'Licence entitlement reconciliation'
            Function      = 'Invoke-IamLicenceReconciliation'
            Frequency     = 'Monthly'
            Iso27001      = @('A.5.15')
            Nist80053     = @('AC-6')
            Soc2          = @('CC6.1')
            Objective     = 'Licences are assigned by role through group-based licensing and reclaimed on deprovisioning.'
        },
        [PSCustomObject]@{
            ControlTestId = 'CT-10'
            Name          = 'Audit trail integrity verification'
            Function      = 'Test-IamAuditTrailIntegrity'
            Frequency     = 'Monthly'
            Iso27001      = @('A.8.15', 'A.8.16')
            Nist80053     = @('AU-9', 'AU-10')
            Soc2          = @('CC7.2')
            Objective     = 'Records of access changes cannot be altered or removed without detection.'
        }
    )
}

function Invoke-IamControlTestSuite {
    <#
        .SYNOPSIS
            Runs every control test and returns a consolidated finding register
            plus a per-control pass/fail result.
    #>
    [CmdletBinding()]
    param()

    $catalog = Get-IamControlTestCatalog
    $allFindings = New-Object System.Collections.Generic.List[object]
    $results = New-Object System.Collections.Generic.List[object]

    foreach ($test in $catalog) {
        $started = Get-Date
        $status = 'Pass'
        $count = 0
        $critical = 0
        $errorMessage = $null

        try {
            if ($test.Function -eq 'Test-IamAuditTrailIntegrity') {
                $integrity = Test-IamAuditTrailIntegrity -Detailed
                if (-not $integrity.Intact) {
                    $status = 'Fail'
                    $count = @($integrity.Findings).Count
                    $critical = $count
                    foreach ($f in $integrity.Findings) {
                        $allFindings.Add((New-IamFinding -Category 'AuditTrailIntegrity' -Severity 'Critical' `
                            -Summary "Audit trail record $($f.Sequence): $($f.Issue)" `
                            -Recommendation 'Investigate immediately. Evidence integrity has been compromised and records from this point cannot be relied upon.' `
                            -ControlReferences @('AU-9', 'A.8.15', 'CC7.2') `
                            -Evidence @{ sequence = $f.Sequence; issue = $f.Issue; detail = $f.Detail }))
                    }
                }
            }
            else {
                $findings = @(& $test.Function)
                $count = $findings.Count
                $critical = @($findings | Where-Object { $_.Severity -eq 'Critical' }).Count
                $actionable = @($findings | Where-Object { $_.Severity -ne 'Informational' }).Count

                foreach ($f in $findings) {
                    Add-Member -InputObject $f -MemberType NoteProperty -Name 'ControlTestId' -Value $test.ControlTestId -Force
                    $allFindings.Add($f)
                }

                if ($actionable -gt 0) { $status = 'Fail' }
            }
        }
        catch {
            $status = 'Error'
            $errorMessage = $_.Exception.Message
            Write-Warning "IAMLab: control test $($test.ControlTestId) errored: $errorMessage"
        }

        $results.Add([PSCustomObject]@{
            ControlTestId   = $test.ControlTestId
            Name            = $test.Name
            Function        = $test.Function
            Frequency       = $test.Frequency
            Status          = $status
            FindingCount    = $count
            CriticalCount   = $critical
            Iso27001        = ($test.Iso27001 -join '; ')
            Nist80053       = ($test.Nist80053 -join '; ')
            Soc2            = ($test.Soc2 -join '; ')
            Objective       = $test.Objective
            ExecutedOn      = (Get-IamReferenceDate).ToString('yyyy-MM-dd')
            DurationMs      = [int]((Get-Date) - $started).TotalMilliseconds
            Error           = $errorMessage
        })
    }

    return [PSCustomObject]@{
        Results  = $results.ToArray()
        Findings = $allFindings.ToArray()
    }
}

function Export-IamEvidence {
    <#
        .SYNOPSIS
            Runs the control test suite and writes the audit evidence pack.
        .DESCRIPTION
            Writes, into evidence/reports/<date>/:

              control-test-results.csv    per-control pass/fail with mappings
              findings-register.csv       every finding, sorted by severity
              findings-register.json      the same, with full evidence detail
              entitlement-inventory.csv   who holds what, as at the run date
              audit-trail-integrity.txt   hash chain verification result
              campaign-summary.csv        closed campaign statistics
              MANIFEST.json               SHA-256 of every artifact above

            The manifest is the point. Hand an auditor the folder and they can
            verify nothing in it changed after it was produced.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [string]$OutputPath,
        [string]$GeneratedBy
    )

    $config = Get-IamConfiguration
    $referenceDate = Get-IamReferenceDate

    $outDir = if ($OutputPath) { $OutputPath } else { Join-Path $config.Paths.Reports $referenceDate.ToString('yyyy-MM-dd') }

    if (-not $PSCmdlet.ShouldProcess($outDir, 'Write audit evidence pack')) { return }

    if (-not (Test-Path -LiteralPath $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }

    Write-Verbose 'IAMLab: running control test suite'
    $suite = Invoke-IamControlTestSuite

    # 1. Control test results
    $suite.Results | Export-Csv -LiteralPath (Join-Path $outDir 'control-test-results.csv') -NoTypeInformation -Encoding UTF8

    # 2. Findings register (flattened for CSV, full detail in JSON)
    $flat = foreach ($f in $suite.Findings) {
        [PSCustomObject]@{
            FindingId      = $f.FindingId
            ControlTestId  = (Get-IamPropertyOrDefault -InputObject $f -Name 'ControlTestId' -Default 'CT-10')
            Severity       = $f.Severity
            Category       = $f.Category
            Account        = $f.SamAccountName
            Name           = $f.DisplayName
            Department     = $f.Department
            Entitlement    = $f.EntitlementId
            Summary        = $f.Summary
            Recommendation = $f.Recommendation
            Owner          = $f.Owner
            Controls       = ($f.ControlReferences -join '; ')
            DetectedOn     = $f.DetectedOn
            Evidence       = ($f.Evidence | ConvertTo-Json -Depth 6 -Compress)
        }
    }

    @($flat) | Sort-Object @{ Expression = { Get-IamSeverityRank $_.Severity } }, Category |
        Export-Csv -LiteralPath (Join-Path $outDir 'findings-register.csv') -NoTypeInformation -Encoding UTF8

    $suite.Findings | ConvertTo-Json -Depth 10 |
        Set-Content -LiteralPath (Join-Path $outDir 'findings-register.json') -Encoding UTF8

    # 3. Entitlement inventory: the raw "who has what" an auditor will sample
    $inventory = foreach ($access in @(Get-IamEffectiveAccess -IncludeDisabled)) {
        foreach ($held in $access.HeldEntitlements) {
            [PSCustomObject]@{
                Account        = $access.SamAccountName
                Name           = $access.DisplayName
                Department     = $access.Department
                JobTitle       = $access.JobTitle
                RoleId         = $access.RoleId
                AccountType    = $access.AccountType
                Enabled        = $access.Enabled
                Manager        = $access.Manager
                EntitlementId  = $held.EntitlementId
                Entitlement    = $held.DisplayName
                System         = $held.System
                RiskLevel      = $held.RiskLevel
                Privileged     = $held.Privileged
                GrantSource    = $held.Source
                GrantedOn      = $held.GrantedOn
                Ticket         = $held.Ticket
                ApprovedBy     = $held.ApprovedBy
                SodFunctions   = ($held.SodFunctions -join '; ')
                EntitlementOwner = $held.Owner
            }
        }
    }
    @($inventory) | Export-Csv -LiteralPath (Join-Path $outDir 'entitlement-inventory.csv') -NoTypeInformation -Encoding UTF8

    # 4. Audit trail integrity
    $integrity = Test-IamAuditTrailIntegrity -Detailed
    $integrityReport = @(
        'AUDIT TRAIL INTEGRITY VERIFICATION'
        '=================================='
        ''
        "Verified on      : $((Get-Date).ToUniversalTime().ToString('o'))"
        "Reference date   : $($referenceDate.ToString('yyyy-MM-dd'))"
        "Trail file       : $($config.Paths.AuditTrail)"
        "Record count     : $($integrity.RecordCount)"
        "Hash algorithm   : $($config.evidence.hashAlgorithm)"
        "Chain intact     : $($integrity.Intact)"
        ''
        $integrity.Message
        ''
    )
    if (-not $integrity.Intact) {
        $integrityReport += 'FINDINGS'
        $integrityReport += '--------'
        foreach ($f in $integrity.Findings) {
            $integrityReport += "  Line $($f.Line) / sequence $($f.Sequence): $($f.Issue) - $($f.Detail)"
        }
    }
    $integrityReport | Set-Content -LiteralPath (Join-Path $outDir 'audit-trail-integrity.txt') -Encoding UTF8

    # 5. Campaign summaries
    $campaignRows = @()
    if (Test-Path -LiteralPath $config.Paths.Campaigns) {
        foreach ($file in (Get-ChildItem -LiteralPath $config.Paths.Campaigns -Filter '*.json' -ErrorAction SilentlyContinue)) {
            $camp = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
            $stats = Get-IamPropertyOrDefault -InputObject $camp -Name 'statistics'
            $campaignRows += [PSCustomObject]@{
                CampaignId          = $camp.campaignId
                Name                = $camp.name
                Scope               = $camp.scope
                Status              = $camp.status
                OpenedOn            = $camp.openedOn
                DueDate             = $camp.dueDate
                ClosedOn            = $camp.closedOn
                TotalItems          = $camp.itemCount
                AutoCertified       = $(if ($stats) { $stats.autoCertified } else { $null })
                ReviewerDecided     = $(if ($stats) { $stats.reviewerDecided } else { $null })
                NonResponse         = $(if ($stats) { $stats.nonResponse } else { $null })
                Approved            = $(if ($stats) { $stats.approved } else { $null })
                Revoked             = $(if ($stats) { $stats.revoked } else { $null })
                RevocationsExecuted = $(if ($stats) { $stats.revocationsExecuted } else { $null })
                RevocationFailures  = $(if ($stats) { $stats.revocationFailures } else { $null })
                ResponseRatePct     = $(if ($stats) { $stats.responseRatePct } else { $null })
            }
        }
    }
    if ($campaignRows.Count -gt 0) {
        @($campaignRows) | Export-Csv -LiteralPath (Join-Path $outDir 'campaign-summary.csv') -NoTypeInformation -Encoding UTF8
    }

    # 6. Integrity manifest
    $artifacts = Get-ChildItem -LiteralPath $outDir -File | Where-Object { $_.Name -ne 'MANIFEST.json' }
    $manifest = [PSCustomObject]@{
        generatedUtc    = (Get-Date).ToUniversalTime().ToString('o')
        generatedBy     = $(if ($GeneratedBy) { $GeneratedBy } else { "$($env:USERNAME)@$($env:COMPUTERNAME)" })
        referenceDate   = $referenceDate.ToString('yyyy-MM-dd')
        provider        = $config.provider
        domain          = $config.onPremDomain
        hashAlgorithm   = 'SHA256'
        directoryState  = @{
            path   = $config.Paths.DirectoryState
            sha256 = $(if (Test-Path -LiteralPath $config.Paths.DirectoryState) { (Get-FileHash -LiteralPath $config.Paths.DirectoryState -Algorithm SHA256).Hash } else { $null })
        }
        auditTrail      = @{
            path        = $config.Paths.AuditTrail
            recordCount = $integrity.RecordCount
            chainIntact = $integrity.Intact
            sha256      = $(if (Test-Path -LiteralPath $config.Paths.AuditTrail) { (Get-FileHash -LiteralPath $config.Paths.AuditTrail -Algorithm SHA256).Hash } else { $null })
        }
        summary         = @{
            controlTestsRun    = @($suite.Results).Count
            controlTestsPassed = @($suite.Results | Where-Object { $_.Status -eq 'Pass' }).Count
            controlTestsFailed = @($suite.Results | Where-Object { $_.Status -eq 'Fail' }).Count
            totalFindings      = @($suite.Findings).Count
            criticalFindings   = @($suite.Findings | Where-Object { $_.Severity -eq 'Critical' }).Count
            highFindings       = @($suite.Findings | Where-Object { $_.Severity -eq 'High' }).Count
        }
        artifacts       = @(
            foreach ($a in $artifacts) {
                @{
                    name   = $a.Name
                    bytes  = $a.Length
                    sha256 = (Get-FileHash -LiteralPath $a.FullName -Algorithm SHA256).Hash
                }
            }
        )
    }

    $manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath (Join-Path $outDir 'MANIFEST.json') -Encoding UTF8

    Write-IamAuditEvent -EventType 'EvidencePackGenerated' -Action 'Export-IamEvidence' `
        -Actor $GeneratedBy -Outcome 'Informational' `
        -ControlReferences @('AU-9', 'A.8.15', 'CC7.2') `
        -Details @{
            outputPath       = $outDir
            artifactCount    = @($artifacts).Count
            totalFindings    = $manifest.summary.totalFindings
            criticalFindings = $manifest.summary.criticalFindings
            controlsFailed   = $manifest.summary.controlTestsFailed
        } | Out-Null

    return [PSCustomObject]@{
        OutputPath       = $outDir
        Artifacts        = @($artifacts | ForEach-Object { $_.Name })
        ControlsRun      = $manifest.summary.controlTestsRun
        ControlsPassed   = $manifest.summary.controlTestsPassed
        ControlsFailed   = $manifest.summary.controlTestsFailed
        TotalFindings    = $manifest.summary.totalFindings
        CriticalFindings = $manifest.summary.criticalFindings
        HighFindings     = $manifest.summary.highFindings
        AuditChainIntact = $integrity.Intact
    }
}
