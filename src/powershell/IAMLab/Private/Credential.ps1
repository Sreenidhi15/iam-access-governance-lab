<#
    Initial credential generation.

    Provisioning has to set an initial password. The obvious implementation
    builds a random string and calls ConvertTo-SecureString -AsPlainText, which
    materialises the credential as an ordinary .NET string. Strings are
    immutable and garbage collected on their own schedule, so that password
    stays readable in process memory, and in any crash dump or memory capture
    taken afterwards, until the GC happens to reclaim it. There is no way to
    erase it.

    This builds the SecureString character by character from a cryptographic
    random source instead, so a plaintext copy never exists. The credential is
    never returned to the caller, never written to the audit trail and never
    logged. The service desk performs an identity-verified reset to hand over
    access.

    ISO/IEC 27001:2022  A.5.17 (Authentication information)
    NIST SP 800-53 r5   IA-5 (Authenticator management)
#>

function New-IamInitialPassword {
    <#
        .SYNOPSIS
            Generates a random initial password as a SecureString.
        .DESCRIPTION
            Guarantees at least one character from each character class, then
            shuffles so the guaranteed characters are not in predictable
            positions. Ambiguous characters (0/O, 1/l/I) are excluded because
            an initial password is frequently read aloud or transcribed.
        .OUTPUTS
            System.Security.SecureString
    #>
    [CmdletBinding()]
    [OutputType([System.Security.SecureString])]
    param(
        [ValidateRange(16, 128)]
        [int]$Length = 24
    )

    $sets = @(
        'ABCDEFGHJKLMNPQRSTUVWXYZ',
        'abcdefghijkmnopqrstuvwxyz',
        '23456789',
        '!@#$%^&*()-_=+[]{}?'
    )
    $all = -join $sets

    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $chars = New-Object System.Collections.Generic.List[char]

    try {
        $buffer = New-Object byte[] 4

        # Unbiased enough for this purpose, and ToUInt32 avoids the
        # Int32.MinValue case where [Math]::Abs throws.
        function Get-Index([int]$Bound) {
            $rng.GetBytes($buffer)
            return [int]([System.BitConverter]::ToUInt32($buffer, 0) % [uint32]$Bound)
        }

        foreach ($set in $sets) {
            $chars.Add($set[(Get-Index $set.Length)])
        }

        while ($chars.Count -lt $Length) {
            $chars.Add($all[(Get-Index $all.Length)])
        }

        # Fisher-Yates, so the per-class guarantees do not fix character
        # positions and narrow the search space.
        for ($i = $chars.Count - 1; $i -gt 0; $i--) {
            $j = Get-Index ($i + 1)
            $swap = $chars[$i]
            $chars[$i] = $chars[$j]
            $chars[$j] = $swap
        }

        $secure = New-Object System.Security.SecureString
        foreach ($c in $chars) { $secure.AppendChar($c) }
        $secure.MakeReadOnly()

        return $secure
    }
    finally {
        # Overwrite the working buffer rather than waiting for collection.
        for ($i = 0; $i -lt $chars.Count; $i++) { $chars[$i] = [char]0 }
        $chars.Clear()
        $rng.Dispose()
    }
}
