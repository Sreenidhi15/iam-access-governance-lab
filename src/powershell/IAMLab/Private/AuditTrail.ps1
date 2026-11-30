<#
    Tamper-evident audit trail.

    Every state-changing action in this module writes an audit record. Records
    are appended to a JSON Lines file and each one embeds the SHA-256 hash of
    its predecessor, forming a chain.

    The chain does not make the file immutable. Anyone with write access to the
    filesystem can replace it wholesale. What it does is make *selective*
    alteration detectable: you cannot quietly remove the record of a privilege
    grant, or backdate an approval, without invalidating every hash that follows
    it. That is the property an auditor actually tests for, and it is the
    difference between a log and evidence.

    ISO/IEC 27001:2022  A.8.15 (Logging), A.8.16 (Monitoring activities)
    NIST SP 800-53 r5   AU-9 (Protection of audit information), AU-10 (Non-repudiation)
    SOC 2 TSC           CC7.2
#>

function Get-IamStringHash {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Value,

        [string]$Algorithm = 'SHA256'
    )

    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Value)
    $hasher = [System.Security.Cryptography.HashAlgorithm]::Create($Algorithm)
    try {
        $hashBytes = $hasher.ComputeHash($bytes)
        return -join ($hashBytes | ForEach-Object { $_.ToString('x2') })
    }
    finally {
        if ($hasher -is [System.IDisposable]) { $hasher.Dispose() }
    }
}

function ConvertTo-IamCanonicalJson {
    <#
        .SYNOPSIS
            Deterministic JSON for hashing.
        .DESCRIPTION
            Ordered dictionaries serialise in insertion order, so the same record
            always produces the same string and therefore the same hash. Compress
            removes whitespace variation between PowerShell versions.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        $InputObject
    )

    return ($InputObject | ConvertTo-Json -Depth 12 -Compress)
}

function Get-IamLastAuditRecord {
    [CmdletBinding()]
    param()

    $config = Get-IamConfiguration
    $path = $config.Paths.AuditTrail

    if (-not (Test-Path -LiteralPath $path)) { return $null }

    $lastLine = Get-Content -LiteralPath $path -Tail 1 -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($lastLine)) { return $null }

    return ($lastLine | ConvertFrom-Json)
}

function Write-IamAuditEvent {
    <#
        .SYNOPSIS
            Appends a hash-chained record to the audit trail.
        .PARAMETER EventType
            The lifecycle or governance event, e.g. JoinerProvisioned,
            EntitlementRevoked, ReviewDecisionRecorded.
        .PARAMETER Actor
            Who or what performed the action. Automation records the script
            identity, not a human, because claiming a human approved something
            an script did is exactly the kind of thing audit trails exist to
            prevent.
        .PARAMETER Subject
            The account the action was performed against.
        .PARAMETER Outcome
            Success, Failure, or Simulated. Simulated is recorded distinctly so
            that WhatIf runs can never be mistaken for real changes in evidence.
        .PARAMETER ControlReferences
            Framework control identifiers this event provides evidence for.
    #>
    [CmdletBinding(SupportsShouldProcess = $false)]
    param(
        [Parameter(Mandatory)]
        [string]$EventType,

        [Parameter(Mandatory)]
        [string]$Action,

        [string]$Actor = $null,

        [string]$Subject = $null,

        [ValidateSet('Success', 'Failure', 'Simulated', 'Informational')]
        [string]$Outcome = 'Success',

        [hashtable]$Details = @{},

        [string[]]$ControlReferences = @(),

        [string]$CorrelationId = $null
    )

    $config = Get-IamConfiguration

    if (-not $Actor) {
        $Actor = "automation:$($env:USERNAME)@$($env:COMPUTERNAME)"
    }

    if (-not $CorrelationId) {
        $CorrelationId = [guid]::NewGuid().ToString()
    }

    $previous = Get-IamLastAuditRecord
    if ($previous) {
        $sequence = [int]$previous.sequence + 1
        $previousHash = [string]$previous.recordHash
    }
    else {
        $sequence = 1
        $previousHash = 'GENESIS'
    }

    # Ordered so the serialisation is stable and therefore the hash is stable.
    $record = [ordered]@{
        sequence          = $sequence
        timestampUtc      = (Get-Date).ToUniversalTime().ToString('o')
        correlationId     = $CorrelationId
        eventType         = $EventType
        action            = $Action
        actor             = $Actor
        subject           = $Subject
        outcome           = $Outcome
        provider          = $config.provider
        controlReferences = @($ControlReferences)
        details           = $Details
        previousHash      = $previousHash
    }

    $record['recordHash'] = Get-IamStringHash -Value (ConvertTo-IamCanonicalJson -InputObject $record)

    $evidenceDir = Split-Path -Path $config.Paths.AuditTrail -Parent
    if (-not (Test-Path -LiteralPath $evidenceDir)) {
        New-Item -ItemType Directory -Path $evidenceDir -Force | Out-Null
    }

    $line = ConvertTo-IamCanonicalJson -InputObject $record
    Add-Content -LiteralPath $config.Paths.AuditTrail -Value $line -Encoding UTF8

    return [PSCustomObject]$record
}

function Get-IamAuditTrail {
    <#
        .SYNOPSIS
            Reads the audit trail, optionally filtered.
    #>
    [CmdletBinding()]
    param(
        [string]$EventType,
        [string]$Subject,
        [string]$CorrelationId,
        [datetime]$Since,
        [int]$Last = 0
    )

    $config = Get-IamConfiguration
    $path = $config.Paths.AuditTrail

    if (-not (Test-Path -LiteralPath $path)) {
        Write-Verbose "IAMLab: no audit trail found at $path"
        return @()
    }

    $records = Get-Content -LiteralPath $path -Encoding UTF8 |
        Where-Object { -not [string]::IsNullOrWhiteSpace($_) } |
        ForEach-Object { $_ | ConvertFrom-Json }

    if ($EventType)     { $records = $records | Where-Object { $_.eventType -like $EventType } }
    if ($Subject)       { $records = $records | Where-Object { $_.subject -eq $Subject } }
    if ($CorrelationId) { $records = $records | Where-Object { $_.correlationId -eq $CorrelationId } }
    if ($PSBoundParameters.ContainsKey('Since')) {
        $records = $records | Where-Object { [datetime]::Parse($_.timestampUtc) -ge $Since }
    }

    $records = @($records)
    if ($Last -gt 0 -and $records.Count -gt $Last) {
        $records = $records[-$Last..-1]
    }

    return $records
}

function Test-IamAuditTrailIntegrity {
    <#
        .SYNOPSIS
            Recomputes the hash chain and reports any break.
        .DESCRIPTION
            Returns an object describing whether the chain is intact and, if not,
            the sequence number of the first record that fails verification.
            Everything from that point on is untrustworthy.

            This is the function to run in front of an auditor.
    #>
    [CmdletBinding()]
    param(
        [switch]$Detailed
    )

    $config = Get-IamConfiguration
    $path = $config.Paths.AuditTrail

    if (-not (Test-Path -LiteralPath $path)) {
        return [PSCustomObject]@{
            Intact        = $true
            RecordCount   = 0
            Message       = 'No audit trail exists yet. Nothing to verify.'
            FirstBreakAt  = $null
            Findings      = @()
        }
    }

    $lines = @(Get-Content -LiteralPath $path -Encoding UTF8 | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })

    $findings = New-Object System.Collections.Generic.List[object]
    $expectedPreviousHash = 'GENESIS'
    $expectedSequence = 1
    $firstBreak = $null

    for ($i = 0; $i -lt $lines.Count; $i++) {
        $record = $lines[$i] | ConvertFrom-Json

        # Rebuild the record exactly as it was hashed: same fields, same order,
        # with recordHash removed.
        $rebuilt = [ordered]@{
            sequence          = $record.sequence
            timestampUtc      = $record.timestampUtc
            correlationId     = $record.correlationId
            eventType         = $record.eventType
            action            = $record.action
            actor             = $record.actor
            subject           = $record.subject
            outcome           = $record.outcome
            provider          = $record.provider
            controlReferences = @($record.controlReferences)
            details           = $record.details
            previousHash      = $record.previousHash
        }

        $computed = Get-IamStringHash -Value (ConvertTo-IamCanonicalJson -InputObject $rebuilt)

        if ($record.sequence -ne $expectedSequence) {
            $findings.Add([PSCustomObject]@{
                Line     = $i + 1
                Sequence = $record.sequence
                Issue    = 'SequenceGap'
                Detail   = "Expected sequence $expectedSequence, found $($record.sequence). A record has been removed or reordered."
            })
            if ($null -eq $firstBreak) { $firstBreak = $record.sequence }
        }

        if ($record.previousHash -ne $expectedPreviousHash) {
            $findings.Add([PSCustomObject]@{
                Line     = $i + 1
                Sequence = $record.sequence
                Issue    = 'ChainBreak'
                Detail   = "previousHash does not match the hash of the preceding record. The preceding record has been altered or removed."
            })
            if ($null -eq $firstBreak) { $firstBreak = $record.sequence }
        }

        if ($computed -ne $record.recordHash) {
            $findings.Add([PSCustomObject]@{
                Line     = $i + 1
                Sequence = $record.sequence
                Issue    = 'RecordAltered'
                Detail   = "Recomputed hash does not match the stored recordHash. The content of this record has been modified after it was written."
            })
            if ($null -eq $firstBreak) { $firstBreak = $record.sequence }
        }

        $expectedPreviousHash = $record.recordHash
        $expectedSequence = [int]$record.sequence + 1
    }

    $intact = ($findings.Count -eq 0)

    $result = [PSCustomObject]@{
        Intact       = $intact
        RecordCount  = $lines.Count
        FirstBreakAt = $firstBreak
        Message      = if ($intact) {
            "Audit trail verified. $($lines.Count) records, hash chain intact."
        } else {
            "AUDIT TRAIL INTEGRITY FAILURE. $($findings.Count) issue(s) found; first break at sequence $firstBreak. Records from that point forward cannot be relied upon as evidence."
        }
        Findings     = $findings.ToArray()
    }

    if ($Detailed) { return $result }

    Write-Verbose $result.Message
    return $result
}
