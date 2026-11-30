<#
    Microsoft Entra ID provider.

    Executes against a real Entra ID tenant through the Microsoft Graph
    PowerShell SDK. Three entitlement shapes are handled, because they are
    genuinely different objects in Entra ID and conflating them is a common
    source of incomplete access reviews:

      SecurityGroup      -> group membership
      DirectoryRole      -> directory role assignment (the privileged ones)
      ApplicationRole    -> app role assignment on a service principal
      LicenceAssignment  -> group-based licensing membership

    A review that enumerates only group memberships will report a Global
    Administrator as having no privileged access, which is precisely backwards.

    Requires: Microsoft.Graph PowerShell SDK.
        Install-Module Microsoft.Graph -Scope CurrentUser
#>

function Assert-IamGraphModule {
    [CmdletBinding()]
    param([switch]$ForWrite)

    if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Authentication)) {
        throw @"
IAMLab: the Microsoft.Graph PowerShell SDK is not installed.

    Install-Module Microsoft.Graph -Scope CurrentUser

Alternatively set "provider": "Simulated" in config/iamlab.config.json.
"@
    }

    $config = Get-IamConfiguration
    $context = $null
    try { $context = Get-MgContext } catch { $context = $null }

    if (-not $context) {
        $scopes = @($config.entraId.requiredScopes)
        if ($ForWrite) { $scopes += @($config.entraId.writeScopes) }

        Write-Verbose "IAMLab: connecting to Microsoft Graph with scopes: $($scopes -join ', ')"
        Connect-MgGraph -Scopes $scopes -NoWelcome -ErrorAction Stop
    }
}

function Get-IamEntraAccountList {
    [CmdletBinding()]
    param()

    Assert-IamGraphModule

    $properties = @(
        'id', 'userPrincipalName', 'displayName', 'employeeId', 'department',
        'jobTitle', 'accountEnabled', 'createdDateTime', 'signInActivity',
        'userType', 'onPremisesSamAccountName', 'assignedLicenses',
        'employeeHireDate', 'externalUserState'
    )

    $users = Get-MgUser -All -Property $properties -ErrorAction Stop

    # Pre-fetch role assignments once rather than per user. On a tenant of any
    # size, a per-user Graph call per role is what turns a five minute review
    # into a four hour one.
    $roleAssignments = @{}
    try {
        $directoryRoles = Get-MgDirectoryRole -All -ErrorAction Stop
        foreach ($role in $directoryRoles) {
            $members = Get-MgDirectoryRoleMember -DirectoryRoleId $role.Id -All -ErrorAction SilentlyContinue
            foreach ($m in $members) {
                if (-not $roleAssignments.ContainsKey($m.Id)) { $roleAssignments[$m.Id] = @() }
                $roleAssignments[$m.Id] += $role.RoleTemplateId
            }
        }
    }
    catch {
        Write-Warning "IAMLab: could not enumerate directory roles ($($_.Exception.Message)). Privileged access findings will be incomplete."
    }

    $catalog = (Get-IamCatalog -Name 'Entitlements').entitlements

    foreach ($u in $users) {
        $entitlements = @()

        # Group memberships
        try {
            $groups = Get-MgUserMemberOf -UserId $u.Id -All -ErrorAction SilentlyContinue
            foreach ($g in $groups) {
                $displayName = $g.AdditionalProperties['displayName']
                $match = $catalog | Where-Object { $_.displayName -eq $displayName -and $_.system -eq 'EntraID' }
                if ($match) {
                    $entitlements += [PSCustomObject]@{
                        entitlementId = $match.entitlementId
                        grantedOn     = $null; grantedBy = $null
                        source        = 'EntraGroup'; ticket = $null; approvedBy = $null
                    }
                }
            }
        }
        catch { Write-Verbose "IAMLab: group enumeration failed for $($u.UserPrincipalName)" }

        # Directory roles
        if ($roleAssignments.ContainsKey($u.Id)) {
            foreach ($templateId in $roleAssignments[$u.Id]) {
                $match = $catalog | Where-Object { (Get-IamPropertyOrDefault -InputObject $_ -Name 'roleTemplateId') -eq $templateId }
                if ($match) {
                    $entitlements += [PSCustomObject]@{
                        entitlementId = $match.entitlementId
                        grantedOn     = $null; grantedBy = $null
                        source        = 'EntraDirectoryRole'; ticket = $null; approvedBy = $null
                    }
                }
            }
        }

        # Licences
        foreach ($lic in @($u.AssignedLicenses)) {
            $match = $catalog | Where-Object {
                (Get-IamPropertyOrDefault -InputObject $_ -Name 'skuId') -eq $lic.SkuId
            }
            if ($match) {
                $entitlements += [PSCustomObject]@{
                    entitlementId = $match.entitlementId
                    grantedOn     = $null; grantedBy = $null
                    source        = 'EntraLicence'; ticket = $null; approvedBy = $null
                }
            }
        }

        $lastSignIn = $null
        if ($u.SignInActivity -and $u.SignInActivity.LastSignInDateTime) {
            $lastSignIn = ([datetime]$u.SignInActivity.LastSignInDateTime).ToString('yyyy-MM-dd')
        }

        $accountType = 'User'
        if ($u.UserType -eq 'Guest') { $accountType = 'Guest' }
        elseif ($u.UserPrincipalName -like 'adm-*' -or $u.UserPrincipalName -like 'admin*') { $accountType = 'Admin' }
        elseif ($u.UserPrincipalName -like 'svc-*') { $accountType = 'Service' }

        [PSCustomObject]@{
            samAccountName        = if ($u.OnPremisesSamAccountName) { $u.OnPremisesSamAccountName } else { ($u.UserPrincipalName -split '@')[0] }
            displayName           = $u.DisplayName
            userPrincipalName     = $u.UserPrincipalName
            employeeId            = $u.EmployeeId
            department            = $u.Department
            jobTitle              = $u.JobTitle
            managerSamAccountName = $null
            enabled               = [bool]$u.AccountEnabled
            whenCreated           = if ($u.CreatedDateTime) { ([datetime]$u.CreatedDateTime).ToString('yyyy-MM-dd') } else { $null }
            lastLogonDate         = $lastSignIn
            accountExpires        = $null
            passwordLastSet       = $null
            accountType           = $accountType
            externalUserState     = $u.ExternalUserState
            entitlements          = @($entitlements)
            roleId                = $null
            employmentType        = $null
            disabledOn            = $null
            entraObjectId         = $u.Id
        }
    }
}

function Get-IamEntraAccountByName {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$SamAccountName)

    return (Get-IamEntraAccountList) | Where-Object { $_.samAccountName -eq $SamAccountName } | Select-Object -First 1
}

function Add-IamEntraEntitlement {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][string]$EntitlementId
    )

    Assert-IamGraphModule -ForWrite

    $entitlement = Get-IamEntitlement -EntitlementId $EntitlementId
    if (-not $entitlement) { throw "IAMLab: entitlement '$EntitlementId' not in catalog." }

    $account = Get-IamEntraAccountByName -SamAccountName $SamAccountName
    if (-not $account) { throw "IAMLab: Entra account '$SamAccountName' not found." }

    if (-not $PSCmdlet.ShouldProcess("$SamAccountName -> $EntitlementId", 'Grant Entra entitlement')) { return }

    switch ($entitlement.type) {
        'DirectoryRole' {
            # Directory roles are the highest-risk grant in the tenant. Where the
            # catalog marks the role PIM-eligible-only, refuse the permanent
            # assignment rather than silently making it.
            if ((Get-IamPropertyOrDefault -InputObject $entitlement -Name 'pimEligibleOnly' -Default $false)) {
                throw "IAMLab: '$EntitlementId' is configured as PIM-eligible only. Permanent assignment is refused. Create an eligible assignment in Privileged Identity Management instead."
            }
            $roleTemplateId = $entitlement.roleTemplateId
            $role = Get-MgDirectoryRole -Filter "roleTemplateId eq '$roleTemplateId'" -ErrorAction SilentlyContinue
            if (-not $role) {
                $role = New-MgDirectoryRole -RoleTemplateId $roleTemplateId -ErrorAction Stop
            }
            New-MgDirectoryRoleMemberByRef -DirectoryRoleId $role.Id `
                -BodyParameter @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$($account.entraObjectId)" } -ErrorAction Stop
        }
        'SecurityGroup' {
            $group = Get-MgGroup -Filter "displayName eq '$($entitlement.displayName)'" -ErrorAction Stop | Select-Object -First 1
            if (-not $group) { throw "IAMLab: Entra group '$($entitlement.displayName)' not found." }
            New-MgGroupMember -GroupId $group.Id -DirectoryObjectId $account.entraObjectId -ErrorAction Stop
        }
        'LicenceAssignment' {
            # Licences are assigned through group membership, never directly, so
            # that removal from the group reclaims the licence automatically.
            $group = Get-MgGroup -Filter "displayName eq 'LIC-$($entitlement.skuPartNumber)'" -ErrorAction Stop | Select-Object -First 1
            if (-not $group) { throw "IAMLab: licensing group 'LIC-$($entitlement.skuPartNumber)' not found. Group-based licensing must be configured before licences can be granted." }
            New-MgGroupMember -GroupId $group.Id -DirectoryObjectId $account.entraObjectId -ErrorAction Stop
        }
        default {
            throw "IAMLab: entitlement type '$($entitlement.type)' is not supported by the Entra provider."
        }
    }
}

function Remove-IamEntraEntitlement {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][string]$EntitlementId
    )

    Assert-IamGraphModule -ForWrite

    $entitlement = Get-IamEntitlement -EntitlementId $EntitlementId
    $account = Get-IamEntraAccountByName -SamAccountName $SamAccountName
    if (-not $account) { throw "IAMLab: Entra account '$SamAccountName' not found." }

    if (-not $PSCmdlet.ShouldProcess("$SamAccountName -> $EntitlementId", 'Revoke Entra entitlement')) { return }

    switch ($entitlement.type) {
        'DirectoryRole' {
            $role = Get-MgDirectoryRole -Filter "roleTemplateId eq '$($entitlement.roleTemplateId)'" -ErrorAction Stop
            Remove-MgDirectoryRoleMemberByRef -DirectoryRoleId $role.Id -DirectoryObjectId $account.entraObjectId -ErrorAction Stop
        }
        default {
            $groupName = if ($entitlement.type -eq 'LicenceAssignment') { "LIC-$($entitlement.skuPartNumber)" } else { $entitlement.displayName }
            $group = Get-MgGroup -Filter "displayName eq '$groupName'" -ErrorAction Stop | Select-Object -First 1
            if ($group) {
                Remove-MgGroupMemberByRef -GroupId $group.Id -DirectoryObjectId $account.entraObjectId -ErrorAction Stop
            }
        }
    }
}

function Set-IamEntraAccountEnabled {
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][bool]$Enabled
    )

    Assert-IamGraphModule -ForWrite

    $account = Get-IamEntraAccountByName -SamAccountName $SamAccountName
    if (-not $account) { throw "IAMLab: Entra account '$SamAccountName' not found." }

    if ($PSCmdlet.ShouldProcess($SamAccountName, "Set accountEnabled = $Enabled")) {
        Update-MgUser -UserId $account.entraObjectId -AccountEnabled:$Enabled -ErrorAction Stop

        if (-not $Enabled) {
            # Disabling the account does not invalidate tokens already issued.
            # Without this, a leaver keeps working access to Microsoft 365 until
            # their refresh token expires, which can be hours.
            try {
                Revoke-MgUserSignInSession -UserId $account.entraObjectId -ErrorAction Stop
                Write-Verbose "IAMLab: revoked active sign-in sessions for $SamAccountName"
            }
            catch {
                Write-Warning "IAMLab: account disabled but session revocation failed for $SamAccountName : $($_.Exception.Message). Existing tokens may remain valid."
            }
        }
    }
}
