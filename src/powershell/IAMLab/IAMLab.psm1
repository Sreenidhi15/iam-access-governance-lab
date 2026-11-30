#Requires -Version 5.1
<#
    IAMLab module loader.

    Private functions are dot-sourced first so that public functions can rely on
    them. Only the functions named in IAMLab.psd1 are exported.
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ModuleRoot = $PSScriptRoot

# Declared up front because Set-StrictMode makes reading an unassigned variable
# a terminating error, and the lazy-load caches are read before they are written.
$script:IamConfig         = $null
$script:IamCatalogCache   = $null
$script:IamDirectoryState = $null

$privateFiles = @(
    'Private\Configuration.ps1'
    'Private\Credential.ps1'
    'Private\AuditTrail.ps1'
    'Private\Providers\SimulatedProvider.ps1'
    'Private\Providers\ActiveDirectoryProvider.ps1'
    'Private\Providers\EntraIdProvider.ps1'
    'Private\ProviderDispatch.ps1'
)

$publicFiles = @(
    'Public\DirectoryCore.ps1'
    'Public\Lifecycle.ps1'
    'Public\Governance.ps1'
    'Public\Campaign.ps1'
    'Public\Reporting.ps1'
)

foreach ($relativePath in ($privateFiles + $publicFiles)) {
    $fullPath = Join-Path -Path $script:ModuleRoot -ChildPath $relativePath
    if (-not (Test-Path -LiteralPath $fullPath)) {
        throw "IAMLab: required module file not found: $relativePath"
    }
    . $fullPath
}
