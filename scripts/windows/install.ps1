<#
.SYNOPSIS
Install or remove the SafeCAC key storage provider.

.DESCRIPTION
Run from the folder build.ps1 made (or the unzipped package), in PowerShell
started as administrator. Install copies the tools to
"%ProgramFiles%\SafeCAC\Key Storage Provider", registers the provider
(pqksp.dll into System32, and the 32-bit one into SysWOW64), links the
certificates of the cards in the readers into your certificate store, and
lists what the provider sees.

Certificates are linked for the account running this script. If you elevate
with another account, run "pqksp-setup certs" afterwards as the card's user.

.PARAMETER Uninstall
Remove the linked certificates, the registration, the DLLs and the tools.

.PARAMETER SkipCerts
Do not link certificates now.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File .\install.ps1
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [switch]$Uninstall,
    [switch]$SkipCerts
)

$ErrorActionPreference = 'Stop'
$home64 = Join-Path $env:ProgramFiles 'SafeCAC\Key Storage Provider'

function Invoke-Setup([string]$folder, [string[]]$arguments) {
    & (Join-Path $folder 'pqksp-setup.exe') @arguments
    if ($LASTEXITCODE -ne 0) { throw "pqksp-setup $($arguments -join ' ') failed (exit code $LASTEXITCODE)" }
}

if ($Uninstall) {
    if (-not (Test-Path (Join-Path $home64 'pqksp-setup.exe'))) { throw "SafeCAC is not installed in $home64" }
    Invoke-Setup $home64 @('remove-certs')
    Invoke-Setup $home64 @('unregister')
    # The tools may still be running elsewhere; leave them if so.
    Remove-Item -Recurse -Force $home64 -ErrorAction Continue
    Write-Host 'SafeCAC key storage provider removed.'
    return
}

if (-not [Environment]::Is64BitOperatingSystem) { throw 'This package is for 64-bit Windows.' }
foreach ($name in 'pqksp.dll', 'pqksp-setup.exe') {
    if (-not (Test-Path (Join-Path $PSScriptRoot $name))) { throw "$name is missing beside install.ps1" }
}

New-Item -ItemType Directory -Force $home64 | Out-Null
Copy-Item (Join-Path $PSScriptRoot '*') $home64 -Recurse -Force
# register takes pqksp.dll and x86\pqksp.dll from beside pqksp-setup.exe.
Invoke-Setup $home64 @('register')
if (-not $SkipCerts) { Invoke-Setup $home64 @('certs') }
Invoke-Setup $home64 @('status')

Write-Host ''
Write-Host "Installed in $home64."
Write-Host "Test signing with each key:  & '$home64\pqksp-setup.exe' selftest"
if (Test-Path (Join-Path $home64 'x86\pqksp-setup.exe')) {
    Write-Host "The same through 32-bit CNG: & '$home64\x86\pqksp-setup.exe' selftest"
}
