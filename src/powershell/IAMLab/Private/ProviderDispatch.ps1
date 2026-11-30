<#
    Provider dispatch.

    Routes directory operations to the configured provider. The governance and
    lifecycle code calls these functions and never references a provider
    directly, which is what allows the same reviewed and tested logic to run
    against a JSON file in CI and a live domain in the lab.
#>

function Get-IamProviderName {
    [CmdletBinding()]
    param()

    $config = Get-IamConfiguration
    $provider = $config.provider

    if ($provider -notin @('Simulated', 'ActiveDirectory', 'EntraID', 'Hybrid')) {
        throw "IAMLab: unknown provider '$provider' in config. Expected Simulated, ActiveDirectory, EntraID or Hybrid."
    }

    return $provider
}

function Get-IamDirectoryAccountList {
    <#
        .SYNOPSIS
            Every account the configured provider knows about.
        .DESCRIPTION
            In Hybrid mode the on-premises and cloud directories are both read
            and merged on samAccountName. Accounts present in one directory and
            not the other are retained and flagged, because a cloud-only account
            that bypassed the on-premises joiner process is itself a finding.
    #>
    [CmdletBinding()]
    param()

    switch (Get-IamProviderName) {
        'Simulated'       { return Get-IamSimulatedAccountList }
        'ActiveDirectory' { return Get-IamAdAccountList }
        'EntraID'         { return Get-IamEntraAccountList }
        'Hybrid'          { return Merge-IamHybridAccountList }
    }
}

function Merge-IamHybridAccountList {
    [CmdletBinding()]
    param()

    $onPrem = @(Get-IamAdAccountList)
    $cloud  = @(Get-IamEntraAccountList)

    $merged = @{}

    foreach ($a in $onPrem) {
        $a | Add-Member -MemberType NoteProperty -Name 'presentOnPrem' -Value $true -Force
        $a | Add-Member -MemberType NoteProperty -Name 'presentInCloud' -Value $false -Force
        $merged[$a.samAccountName] = $a
    }

    foreach ($c in $cloud) {
        if ($merged.ContainsKey($c.samAccountName)) {
            $existing = $merged[$c.samAccountName]
            $existing.entitlements = @($existing.entitlements) + @($c.entitlements)
            $existing.presentInCloud = $true

            # The cloud sign-in record is usually the more recent and more
            # reliable indicator of whether an identity is actually in use.
            if ($c.lastLogonDate -and (-not $existing.lastLogonDate -or $c.lastLogonDate -gt $existing.lastLogonDate)) {
                $existing.lastLogonDate = $c.lastLogonDate
            }

            $existing | Add-Member -MemberType NoteProperty -Name 'entraObjectId' -Value $c.entraObjectId -Force
        }
        else {
            $c | Add-Member -MemberType NoteProperty -Name 'presentOnPrem' -Value $false -Force
            $c | Add-Member -MemberType NoteProperty -Name 'presentInCloud' -Value $true -Force
            $merged[$c.samAccountName] = $c
        }
    }

    return @($merged.Values)
}

function Get-IamDirectoryAccount {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$SamAccountName)

    switch (Get-IamProviderName) {
        'Simulated'       { return Get-IamSimulatedAccountByName -SamAccountName $SamAccountName }
        'ActiveDirectory' { return Get-IamAdAccountByName -SamAccountName $SamAccountName }
        'EntraID'         { return Get-IamEntraAccountByName -SamAccountName $SamAccountName }
        'Hybrid'          { return (Merge-IamHybridAccountList) | Where-Object { $_.samAccountName -eq $SamAccountName } | Select-Object -First 1 }
    }
}

function New-IamDirectoryAccount {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)]$Account)

    switch (Get-IamProviderName) {
        'Simulated'       { return New-IamSimulatedAccount -Account $Account }
        'ActiveDirectory' { return New-IamAdAccount -Account $Account }
        'Hybrid'          { return New-IamAdAccount -Account $Account }
        'EntraID'         {
            throw 'IAMLab: account creation through the EntraID provider is intentionally not implemented. In a hybrid identity model the on-premises directory is the source of authority for employee accounts and Entra Connect projects them to the cloud. Creating cloud-only employee accounts bypasses the joiner control entirely.'
        }
    }
}

function Set-IamDirectoryAccountEnabled {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][bool]$Enabled
    )

    switch (Get-IamProviderName) {
        'Simulated'       { return Set-IamSimulatedAccountEnabled -SamAccountName $SamAccountName -Enabled $Enabled }
        'ActiveDirectory' { return Set-IamAdAccountEnabled -SamAccountName $SamAccountName -Enabled $Enabled }
        'EntraID'         { return Set-IamEntraAccountEnabled -SamAccountName $SamAccountName -Enabled $Enabled }
        'Hybrid'          {
            # On-premises first, because Entra Connect will propagate the disable
            # on its next sync cycle anyway. Then cloud, explicitly, so that the
            # sign-in session revocation happens immediately rather than waiting
            # up to 30 minutes for sync.
            Set-IamAdAccountEnabled -SamAccountName $SamAccountName -Enabled $Enabled
            try { Set-IamEntraAccountEnabled -SamAccountName $SamAccountName -Enabled $Enabled }
            catch { Write-Warning "IAMLab: on-premises disable succeeded but cloud disable failed for $SamAccountName : $($_.Exception.Message)" }
        }
    }
}

function Add-IamDirectoryEntitlement {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][string]$EntitlementId,
        [string]$Source = 'Manual',
        [string]$GrantedBy = $null,
        [string]$Ticket = $null,
        [string]$ApprovedBy = $null
    )

    $entitlement = Get-IamEntitlement -EntitlementId $EntitlementId
    if (-not $entitlement) {
        throw "IAMLab: '$EntitlementId' is not a registered entitlement. Automation will not grant access that is not in the catalog, because an entitlement nobody has defined is an entitlement nobody can review."
    }

    switch (Get-IamProviderName) {
        'Simulated' {
            return Add-IamSimulatedEntitlement -SamAccountName $SamAccountName -EntitlementId $EntitlementId `
                       -Source $Source -GrantedBy $GrantedBy -Ticket $Ticket -ApprovedBy $ApprovedBy
        }
        'ActiveDirectory' { return Add-IamAdEntitlement -SamAccountName $SamAccountName -EntitlementId $EntitlementId }
        'EntraID'         { return Add-IamEntraEntitlement -SamAccountName $SamAccountName -EntitlementId $EntitlementId }
        'Hybrid' {
            if ($entitlement.system -eq 'EntraID') {
                return Add-IamEntraEntitlement -SamAccountName $SamAccountName -EntitlementId $EntitlementId
            }
            return Add-IamAdEntitlement -SamAccountName $SamAccountName -EntitlementId $EntitlementId
        }
    }
}

function Remove-IamDirectoryEntitlement {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][string]$EntitlementId
    )

    $entitlement = Get-IamEntitlement -EntitlementId $EntitlementId

    switch (Get-IamProviderName) {
        'Simulated'       { return Remove-IamSimulatedEntitlement -SamAccountName $SamAccountName -EntitlementId $EntitlementId }
        'ActiveDirectory' { return Remove-IamAdEntitlement -SamAccountName $SamAccountName -EntitlementId $EntitlementId }
        'EntraID'         { return Remove-IamEntraEntitlement -SamAccountName $SamAccountName -EntitlementId $EntitlementId }
        'Hybrid' {
            if ($entitlement -and $entitlement.system -eq 'EntraID') {
                return Remove-IamEntraEntitlement -SamAccountName $SamAccountName -EntitlementId $EntitlementId
            }
            return Remove-IamAdEntitlement -SamAccountName $SamAccountName -EntitlementId $EntitlementId
        }
    }
}

function Set-IamDirectoryAccountProperty {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][hashtable]$Property
    )

    switch (Get-IamProviderName) {
        'Simulated'       { return Set-IamSimulatedAccountProperty -SamAccountName $SamAccountName -Property $Property }
        'ActiveDirectory' { return Set-IamAdAccountProperty -SamAccountName $SamAccountName -Property $Property }
        'Hybrid'          { return Set-IamAdAccountProperty -SamAccountName $SamAccountName -Property $Property }
        'EntraID'         { throw 'IAMLab: attribute writes through the EntraID provider are not implemented; on-premises AD is the source of authority for synchronised attributes.' }
    }
}
