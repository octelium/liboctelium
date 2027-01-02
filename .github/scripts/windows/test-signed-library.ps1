param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('amd64', 'arm64')]
    [string]$Arch
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$temporaryPath = Join-Path ([System.IO.Path]::GetTempPath()) "octelium-signed-library-$([guid]::NewGuid())"

function Assert-SignatureRejected {
    param(
        [string]$Path,
        [string]$Pattern
    )

    $message = $null
    try {
        & "$PSScriptRoot/verify-signatures.ps1" -FilePath $Path
    } catch {
        $message = $_.Exception.Message
    }
    if ($null -eq $message -or $message -notmatch $Pattern) {
        throw "Expected $Path to be rejected with '$Pattern', got '$message'"
    }
}

Expand-Archive -LiteralPath "signed/liboctelium-windows-$Arch.zip" -DestinationPath $temporaryPath
$library = Join-Path $temporaryPath 'octelium.dll'
& "$PSScriptRoot/verify-signatures.ps1" -FilePath $library

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class LibOctelium {
    [DllImport(@"$library")]
    public static extern IntPtr octelium_version();
}
"@
$version = [System.Runtime.InteropServices.Marshal]::PtrToStringUTF8([LibOctelium]::octelium_version())
$expectedVersion = (Select-String -Path Cargo.toml -Pattern '^version = "(.+)"$' -List).Matches[0].Groups[1].Value
if ($version -cne $expectedVersion) {
    throw "The signed library has the version '$version', expected '$expectedVersion'"
}
Write-Host "Loaded liboctelium $version"

Assert-SignatureRejected -Path 'unsigned/octelium.dll' -Pattern 'NotSigned'

$tamperedPath = Join-Path $temporaryPath 'tampered.dll'
$bytes = [System.IO.File]::ReadAllBytes($library)
$offset = [int]($bytes.Length / 2)
$bytes[$offset] = $bytes[$offset] -bxor 0xFF
[System.IO.File]::WriteAllBytes($tamperedPath, $bytes)
Assert-SignatureRejected -Path $tamperedPath -Pattern 'HashMismatch'
