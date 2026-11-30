<#
    Configuration and catalog loading.

    Everything the module needs to know about the organization lives in data
    files, not in code: the role catalog, the entitlement catalog and the
    segregation of duties matrix. This is deliberate. An auditor can read and
    challenge a JSON catalog; they cannot read a hashtable buried in a script.
#>

function Get-IamRepositoryRoot {
    [CmdletBinding()]
    param()

    # Module lives at <root>/src/powershell/IAMLab
    $candidate = Resolve-Path -LiteralPath (Join-Path -Path $script:ModuleRoot -ChildPath '..\..\..')
    return $candidate.Path
}

function Get-IamConfiguration {
    <#
        .SYNOPSIS
            Returns the lab configuration, loading it from disk on first use.
        .PARAMETER Refresh
            Discards the cached configuration and reloads it.
    #>
    [CmdletBinding()]
    param(
        [switch]$Refresh
    )

    if ($Refresh -or -not $script:IamConfig) {
        $root = Get-IamRepositoryRoot
        $configPath = Join-Path -Path $root -ChildPath 'config\iamlab.config.json'

        if (-not (Test-Path -LiteralPath $configPath)) {
            throw "IAMLab: configuration file not found at $configPath"
        }

        $config = Get-Content -LiteralPath $configPath -Raw -Encoding UTF8 | ConvertFrom-Json

        # Resolved paths are added at runtime so the data files can move without
        # every script needing to know where they went.
        $paths = [PSCustomObject]@{
            Root           = $root
            Config         = $configPath
            HrFeed         = Join-Path $root 'data\organization\hr-authoritative-feed.csv'
            Roles          = Join-Path $root 'data\organization\roles.json'
            Entitlements   = Join-Path $root 'data\organization\entitlements.json'
            SodMatrix      = Join-Path $root 'data\organization\sod-matrix.json'
            SodExceptions  = Join-Path $root 'data\organization\sod-exceptions.json'
            DriftOverlay   = Join-Path $root 'data\seed\drift-overlay.json'
            State          = Join-Path $root 'state'
            DirectoryState = Join-Path $root 'state\directory.json'
            Campaigns      = Join-Path $root 'state\campaigns'
            Evidence       = Join-Path $root 'evidence'
            AuditTrail     = Join-Path $root 'evidence\audit-trail.jsonl'
            Reports        = Join-Path $root 'evidence\reports'
        }

        Add-Member -InputObject $config -MemberType NoteProperty -Name 'Paths' -Value $paths -Force

        $script:IamConfig = $config
    }

    return $script:IamConfig
}

function Get-IamReferenceDate {
    <#
        .SYNOPSIS
            The date all time-based control tests evaluate against.
        .DESCRIPTION
            Using a fixed reference date from configuration keeps committed
            evidence reproducible: re-running the lab next year produces the same
            findings rather than silently drifting as accounts age.
    #>
    [CmdletBinding()]
    param()

    $config = Get-IamConfiguration

    $hasAsOf = $config.PSObject.Properties.Name -contains 'asOfDate'
    if ($hasAsOf -and $config.asOfDate) {
        return [datetime]::Parse($config.asOfDate, [cultureinfo]::InvariantCulture)
    }

    return (Get-Date).Date
}

function Get-IamCatalog {
    <#
        .SYNOPSIS
            Loads and caches a JSON catalog by name.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('Roles', 'Entitlements', 'SodMatrix', 'SodExceptions', 'DriftOverlay')]
        [string]$Name,

        [switch]$Refresh
    )

    if (-not $script:IamCatalogCache) {
        $script:IamCatalogCache = @{}
    }

    if ($Refresh -or -not $script:IamCatalogCache.ContainsKey($Name)) {
        $config = Get-IamConfiguration
        $path = $config.Paths.$Name

        if (-not (Test-Path -LiteralPath $path)) {
            throw "IAMLab: catalog '$Name' not found at $path"
        }

        $script:IamCatalogCache[$Name] = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    }

    return $script:IamCatalogCache[$Name]
}

function Get-IamRoleDefinition {
    <#
        .SYNOPSIS
            Returns one role definition, or all of them.
    #>
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline)]
        [string]$RoleId
    )

    process {
        $roles = (Get-IamCatalog -Name 'Roles').roles

        if ([string]::IsNullOrWhiteSpace($RoleId)) {
            return $roles
        }

        $match = $roles | Where-Object { $_.roleId -eq $RoleId }
        if (-not $match) {
            throw "IAMLab: role '$RoleId' is not defined in the role catalog. Provisioning is refused for undefined roles; add the role to data/organization/roles.json first."
        }

        return $match
    }
}

function Get-IamEntitlement {
    <#
        .SYNOPSIS
            Returns one entitlement definition, or all of them.
    #>
    [CmdletBinding()]
    param(
        [Parameter(ValueFromPipeline)]
        [string]$EntitlementId
    )

    process {
        $entitlements = (Get-IamCatalog -Name 'Entitlements').entitlements

        if ([string]::IsNullOrWhiteSpace($EntitlementId)) {
            return $entitlements
        }

        return $entitlements | Where-Object { $_.entitlementId -eq $EntitlementId }
    }
}

function Test-IamProperty {
    <#
        .SYNOPSIS
            Safe property existence test for objects deserialised from JSON.
        .DESCRIPTION
            Strict mode makes a missing property a terminating error, and JSON
            catalogs legitimately omit optional fields. This keeps the call sites
            readable.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        $InputObject,

        [Parameter(Mandatory)]
        [string]$Name
    )

    if ($null -eq $InputObject) { return $false }
    return ($InputObject.PSObject.Properties.Name -contains $Name)
}

function Get-IamPropertyOrDefault {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowNull()]
        $InputObject,

        [Parameter(Mandatory)]
        [string]$Name,

        $Default = $null
    )

    if (Test-IamProperty -InputObject $InputObject -Name $Name) {
        $value = $InputObject.$Name
        if ($null -ne $value) { return $value }
    }

    return $Default
}
