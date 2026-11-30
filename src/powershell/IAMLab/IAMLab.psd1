@{
    RootModule          = 'IAMLab.psm1'
    ModuleVersion       = '1.0.0'
    GUID                = 'f3a81c42-6d5e-4b27-9e14-8c0d7a5b3e91'
    Author              = 'Sreenidhi Ramani'
    CompanyName         = 'cyberlab.local (simulation)'
    Copyright           = 'MIT'
    Description         = 'Identity lifecycle management and access governance automation for the cyberlab.local hybrid identity lab. Implements joiner/mover/leaver workflows, segregation of duties analysis, and periodic access review campaigns against Active Directory, Microsoft Entra ID, or a simulated directory.'
    PowerShellVersion   = '5.1'

    FunctionsToExport   = @(
        'Initialize-IamDirectory',
        'Get-IamConfiguration',
        'Get-IamAccount',
        'Get-IamEffectiveAccess',
        'Get-IamRoleDefinition',
        'Get-IamEntitlement',
        'Invoke-IamJoiner',
        'Invoke-IamMover',
        'Invoke-IamLeaver',
        'Invoke-IamSodAnalysis',
        'Invoke-IamOrphanAccountReview',
        'Invoke-IamDormantAccountReview',
        'Invoke-IamPrivilegedAccessReview',
        'Invoke-IamGuestAccessReview',
        'Invoke-IamLicenceReconciliation',
        'Invoke-IamContractorExpiryReview',
        'Invoke-IamLeaverReconciliation',
        'Invoke-IamMoverReconciliation',
        'New-IamReviewCampaign',
        'Submit-IamReviewDecision',
        'Complete-IamReviewCampaign',
        'Invoke-IamRevocation',
        'Write-IamAuditEvent',
        'Get-IamAuditTrail',
        'Test-IamAuditTrailIntegrity',
        'Export-IamEvidence',
        'Get-IamControlTestCatalog',
        'Invoke-IamControlTestSuite',
        'Get-IamCampaign'
    )

    CmdletsToExport     = @()
    VariablesToExport   = @()
    AliasesToExport     = @()

    PrivateData = @{
        PSData = @{
            Tags         = @('IAM', 'Governance', 'ISO27001', 'NIST-800-53', 'SOC2', 'ActiveDirectory', 'EntraID', 'AccessReview', 'GRC')
            LicenseUri   = 'https://opensource.org/licenses/MIT'
            ReleaseNotes = 'Initial release. Simulated, ActiveDirectory and EntraID providers; JML workflows; SoD analysis; access review campaigns; tamper-evident audit trail.'
        }
    }
}
