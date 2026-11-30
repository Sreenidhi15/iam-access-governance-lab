<#
    Active Directory provider.

    Executes against a real on-premises Active Directory domain using the
    ActiveDirectory RSAT module. Entitlements whose catalog entry declares
    system = ActiveDirectory map to security group memberships; the group is
    located by the distinguishedName recorded in the entitlement catalog.

    Requires: RSAT ActiveDirectory module, and an account with delegated rights
    over the target OUs. Least privilege applies to the automation account too:
    it should hold delegated user and group management over the CyberLab OU
    only, never Domain Admin.
#>

function Assert-IamActiveDirectoryModule {
    [CmdletBinding()]
    param()

    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        throw @"
IAMLab: the ActiveDirectory module is not available on this machine.

Install RSAT on Windows 10/11:
    Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0

Or on Windows Server:
    Install-WindowsFeature -Name RSAT-AD-PowerShell

Alternatively set "provider": "Simulated" in config/iamlab.config.json to run
against the JSON directory instead.
"@
    }

    Import-Module ActiveDirectory -ErrorAction Stop
}

function Resolve-IamAdGroupIdentity {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$EntitlementId
    )

    $entitlement = Get-IamEntitlement -EntitlementId $EntitlementId
    if (-not $entitlement) {
        throw "IAMLab: entitlement '$EntitlementId' is not registered in the entitlement catalog. Unmanaged entitlements cannot be granted by automation."
    }

    if ($entitlement.system -ne 'ActiveDirectory') {
        throw "IAMLab: entitlement '$EntitlementId' belongs to system '$($entitlement.system)' and cannot be granted by the ActiveDirectory provider."
    }

    $dn = Get-IamPropertyOrDefault -InputObject $entitlement -Name 'distinguishedName'
    if ($dn) { return $dn }

    return $entitlement.displayName
}

function Get-IamAdAccountList {
    [CmdletBinding()]
    param()

    Assert-IamActiveDirectoryModule
    $config = Get-IamConfiguration

    $searchBase = $config.organizationalUnits.users
    $properties = @(
        'SamAccountName', 'DisplayName', 'UserPrincipalName', 'EmployeeID',
        'Department', 'Title', 'Manager', 'Enabled', 'whenCreated',
        'LastLogonDate', 'AccountExpirationDate', 'PasswordLastSet', 'MemberOf', 'Description'
    )

    # Search the whole CyberLab subtree rather than a single OU so that admin,
    # service and contractor accounts are included. An access review that only
    # looks at the normal user OU misses exactly the accounts that matter most.
    $root = ($searchBase -replace '^OU=Users,', '')

    $adUsers = Get-ADUser -Filter * -SearchBase $root -Properties $properties -ErrorAction Stop

    foreach ($u in $adUsers) {
        $entitlements = @()
        foreach ($groupDn in @($u.MemberOf)) {
            $match = (Get-IamCatalog -Name 'Entitlements').entitlements |
                Where-Object { (Get-IamPropertyOrDefault -InputObject $_ -Name 'distinguishedName') -eq $groupDn }

            if ($match) {
                $entitlements += [PSCustomObject]@{
                    entitlementId = $match.entitlementId
                    grantedOn     = $null
                    grantedBy     = $null
                    source        = 'Directory'
                    ticket        = $null
                    approvedBy    = $null
                }
            }
            else {
                # Group membership with no catalog entry. Surfaced rather than
                # discarded, because unmanaged entitlements are a finding.
                $entitlements += [PSCustomObject]@{
                    entitlementId = "UNMANAGED::$groupDn"
                    grantedOn     = $null
                    grantedBy     = $null
                    source        = 'Directory'
                    ticket        = $null
                    approvedBy    = $null
                }
            }
        }

        [PSCustomObject]@{
            samAccountName        = $u.SamAccountName
            displayName           = $u.DisplayName
            userPrincipalName     = $u.UserPrincipalName
            employeeId            = $u.EmployeeID
            department            = $u.Department
            jobTitle              = $u.Title
            managerSamAccountName = if ($u.Manager) { (Get-ADUser -Identity $u.Manager).SamAccountName } else { $null }
            enabled               = [bool]$u.Enabled
            whenCreated           = if ($u.whenCreated) { $u.whenCreated.ToString('yyyy-MM-dd') } else { $null }
            lastLogonDate         = if ($u.LastLogonDate) { $u.LastLogonDate.ToString('yyyy-MM-dd') } else { $null }
            accountExpires        = if ($u.AccountExpirationDate) { $u.AccountExpirationDate.ToString('yyyy-MM-dd') } else { $null }
            passwordLastSet       = if ($u.PasswordLastSet) { $u.PasswordLastSet.ToString('yyyy-MM-dd') } else { $null }
            accountType           = Get-IamAdAccountType -DistinguishedName $u.DistinguishedName -SamAccountName $u.SamAccountName
            entitlements          = @($entitlements)
            roleId                = $null
            employmentType        = $null
            disabledOn            = $null
        }
    }
}

function Get-IamAdAccountType {
    [CmdletBinding()]
    param(
        [string]$DistinguishedName,
        [string]$SamAccountName
    )

    $config = Get-IamConfiguration

    if ($DistinguishedName -like "*$($config.organizationalUnits.admins)")   { return 'Admin' }
    if ($DistinguishedName -like "*$($config.organizationalUnits.service)")  { return 'Service' }
    if ($SamAccountName -like 'adm-*') { return 'Admin' }
    if ($SamAccountName -like 'svc-*') { return 'Service' }

    return 'User'
}

function Get-IamAdAccountByName {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$SamAccountName)

    return (Get-IamAdAccountList) | Where-Object { $_.samAccountName -eq $SamAccountName } | Select-Object -First 1
}

function New-IamAdAccount {
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)]$Account)

    Assert-IamActiveDirectoryModule
    $config = Get-IamConfiguration

    $targetOu = if ($Account.employmentType -eq 'Contractor') {
        $config.organizationalUnits.contractors
    } else {
        $config.organizationalUnits.users
    }

    # A random initial password that is never returned, never logged and must be
    # changed at first logon. The service desk performs an identity-verified
    # reset to hand over access; the automation never transmits a credential.
    #
    # Built directly as a SecureString so a plaintext copy never exists in
    # process memory. See Private/Credential.ps1.
    $initialPassword = New-IamInitialPassword

    $params = @{
        Name                  = $Account.displayName
        SamAccountName        = $Account.samAccountName
        UserPrincipalName     = $Account.userPrincipalName
        GivenName             = $Account.givenName
        Surname               = $Account.surname
        DisplayName           = $Account.displayName
        EmployeeID            = $Account.employeeId
        Department            = $Account.department
        Title                 = $Account.jobTitle
        Path                  = $targetOu
        AccountPassword       = $initialPassword
        ChangePasswordAtLogon = $true
        Enabled               = $true
        ErrorAction           = 'Stop'
    }

    if ($Account.accountExpires) {
        $params['AccountExpirationDate'] = [datetime]::Parse($Account.accountExpires)
    }

    if ($PSCmdlet.ShouldProcess($Account.samAccountName, 'Create Active Directory account')) {
        New-ADUser @params
    }

    return $Account
}

function Set-IamAdAccountEnabled {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][bool]$Enabled
    )

    Assert-IamActiveDirectoryModule
    $config = Get-IamConfiguration

    if ($PSCmdlet.ShouldProcess($SamAccountName, "Set enabled = $Enabled")) {
        Set-ADUser -Identity $SamAccountName -Enabled $Enabled -ErrorAction Stop

        if (-not $Enabled) {
            # Disabling alone does not terminate an existing Kerberos ticket or
            # an active session. Moving the account also strips inherited
            # delegation from the previous OU.
            $stamp = (Get-Date).ToString('yyyy-MM-dd')
            Set-ADUser -Identity $SamAccountName -Description "Disabled by IAMLab leaver workflow on $stamp" -ErrorAction Stop
            Move-ADObject -Identity (Get-ADUser -Identity $SamAccountName).DistinguishedName `
                          -TargetPath $config.organizationalUnits.disabled -ErrorAction Stop
        }
    }
}

function Add-IamAdEntitlement {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][string]$EntitlementId
    )

    Assert-IamActiveDirectoryModule
    $group = Resolve-IamAdGroupIdentity -EntitlementId $EntitlementId

    if ($PSCmdlet.ShouldProcess("$SamAccountName -> $EntitlementId", 'Add group membership')) {
        Add-ADGroupMember -Identity $group -Members $SamAccountName -ErrorAction Stop
    }
}

function Remove-IamAdEntitlement {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][string]$EntitlementId
    )

    Assert-IamActiveDirectoryModule
    $group = Resolve-IamAdGroupIdentity -EntitlementId $EntitlementId

    if ($PSCmdlet.ShouldProcess("$SamAccountName -> $EntitlementId", 'Remove group membership')) {
        Remove-ADGroupMember -Identity $group -Members $SamAccountName -Confirm:$false -ErrorAction Stop
    }
}

function Set-IamAdAccountProperty {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][hashtable]$Property
    )

    Assert-IamActiveDirectoryModule

    $map = @{
        department     = 'Department'
        jobTitle       = 'Title'
        accountExpires = 'AccountExpirationDate'
        displayName    = 'DisplayName'
    }

    $replace = @{}
    foreach ($key in $Property.Keys) {
        if ($key -eq 'accountExpires') {
            if ($PSCmdlet.ShouldProcess($SamAccountName, "Set account expiry to $($Property[$key])")) {
                Set-ADUser -Identity $SamAccountName -AccountExpirationDate ([datetime]::Parse($Property[$key])) -ErrorAction Stop
            }
            continue
        }
        if ($map.ContainsKey($key)) { $replace[$map[$key]] = $Property[$key] }
    }

    if ($replace.Count -gt 0 -and $PSCmdlet.ShouldProcess($SamAccountName, 'Update account attributes')) {
        Set-ADUser -Identity $SamAccountName -Replace $replace -ErrorAction Stop
    }
}
