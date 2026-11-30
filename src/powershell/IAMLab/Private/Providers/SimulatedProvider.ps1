<#
    Simulated directory provider.

    Backs the directory with a JSON state file instead of a live directory
    service. This exists so the entire governance pipeline can be executed,
    tested and demonstrated on any machine with PowerShell, with no domain
    controller, no tenant and no credentials.

    The simulated provider is not a toy. It implements the same operations with
    the same semantics as the Active Directory and Entra ID providers, and the
    governance code above it cannot tell the difference. That is what makes the
    Pester suite meaningful: the logic under test is the logic that runs in
    production.
#>

function Get-IamSimulatedState {
    [CmdletBinding()]
    param([switch]$Refresh)

    if ($Refresh -or -not $script:IamDirectoryState) {
        $config = Get-IamConfiguration
        $path = $config.Paths.DirectoryState

        if (-not (Test-Path -LiteralPath $path)) {
            throw "IAMLab: simulated directory state not found at $path. Run Initialize-IamDirectory first to build it from the HR feed and the role catalog."
        }

        $script:IamDirectoryState = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    }

    return $script:IamDirectoryState
}

function Save-IamSimulatedState {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        $State
    )

    $config = Get-IamConfiguration
    $path = $config.Paths.DirectoryState

    $stateDir = Split-Path -Path $path -Parent
    if (-not (Test-Path -LiteralPath $stateDir)) {
        New-Item -ItemType Directory -Path $stateDir -Force | Out-Null
    }

    $State.metadata.lastModifiedUtc = (Get-Date).ToUniversalTime().ToString('o')

    $State | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $path -Encoding UTF8
    $script:IamDirectoryState = $State
}

function Get-IamSimulatedAccountList {
    [CmdletBinding()]
    param()

    return @((Get-IamSimulatedState).accounts)
}

function Get-IamSimulatedAccountByName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$SamAccountName
    )

    return (Get-IamSimulatedAccountList) | Where-Object { $_.samAccountName -eq $SamAccountName } | Select-Object -First 1
}

function New-IamSimulatedAccount {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        $Account
    )

    $state = Get-IamSimulatedState

    $existing = $state.accounts | Where-Object { $_.samAccountName -eq $Account.samAccountName }
    if ($existing) {
        throw "IAMLab: account '$($Account.samAccountName)' already exists. Provisioning refused; a duplicate account is an identity uniqueness failure (NIST IA-4, ISO A.5.16)."
    }

    $state.accounts = @($state.accounts) + $Account
    Save-IamSimulatedState -State $state

    return $Account
}

function Set-IamSimulatedAccountEnabled {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][bool]$Enabled,
        [datetime]$EffectiveDate
    )

    $state = Get-IamSimulatedState
    $account = $state.accounts | Where-Object { $_.samAccountName -eq $SamAccountName } | Select-Object -First 1

    if (-not $account) {
        throw "IAMLab: account '$SamAccountName' not found."
    }

    $account.enabled = $Enabled

    if (-not $Enabled) {
        $stamp = if ($PSBoundParameters.ContainsKey('EffectiveDate')) { $EffectiveDate } else { Get-IamReferenceDate }
        if (Test-IamProperty -InputObject $account -Name 'disabledOn') {
            $account.disabledOn = $stamp.ToString('yyyy-MM-dd')
        }
        else {
            Add-Member -InputObject $account -MemberType NoteProperty -Name 'disabledOn' -Value $stamp.ToString('yyyy-MM-dd') -Force
        }
    }

    Save-IamSimulatedState -State $state
    return $account
}

function Add-IamSimulatedEntitlement {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][string]$EntitlementId,
        [string]$Source = 'Manual',
        [string]$GrantedBy = $null,
        [string]$Ticket = $null,
        [string]$ApprovedBy = $null,
        [datetime]$GrantedOn
    )

    $state = Get-IamSimulatedState
    $account = $state.accounts | Where-Object { $_.samAccountName -eq $SamAccountName } | Select-Object -First 1

    if (-not $account) {
        throw "IAMLab: account '$SamAccountName' not found."
    }

    $already = @($account.entitlements) | Where-Object { $_.entitlementId -eq $EntitlementId }
    if ($already) {
        Write-Verbose "IAMLab: '$SamAccountName' already holds '$EntitlementId'; no change."
        return $account
    }

    $grantDate = if ($PSBoundParameters.ContainsKey('GrantedOn')) { $GrantedOn } else { Get-IamReferenceDate }

    $grant = [PSCustomObject]@{
        entitlementId = $EntitlementId
        grantedOn     = $grantDate.ToString('yyyy-MM-dd')
        grantedBy     = $GrantedBy
        source        = $Source
        ticket        = $Ticket
        approvedBy    = $ApprovedBy
    }

    $account.entitlements = @($account.entitlements) + $grant
    Save-IamSimulatedState -State $state

    return $account
}

function Remove-IamSimulatedEntitlement {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][string]$EntitlementId
    )

    $state = Get-IamSimulatedState
    $account = $state.accounts | Where-Object { $_.samAccountName -eq $SamAccountName } | Select-Object -First 1

    if (-not $account) {
        throw "IAMLab: account '$SamAccountName' not found."
    }

    $remaining = @($account.entitlements) | Where-Object { $_.entitlementId -ne $EntitlementId }
    $account.entitlements = @($remaining)

    Save-IamSimulatedState -State $state
    return $account
}

function Set-IamSimulatedAccountProperty {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][hashtable]$Property
    )

    $state = Get-IamSimulatedState
    $account = $state.accounts | Where-Object { $_.samAccountName -eq $SamAccountName } | Select-Object -First 1

    if (-not $account) {
        throw "IAMLab: account '$SamAccountName' not found."
    }

    foreach ($key in $Property.Keys) {
        if (Test-IamProperty -InputObject $account -Name $key) {
            $account.$key = $Property[$key]
        }
        else {
            Add-Member -InputObject $account -MemberType NoteProperty -Name $key -Value $Property[$key] -Force
        }
    }

    Save-IamSimulatedState -State $state
    return $account
}
