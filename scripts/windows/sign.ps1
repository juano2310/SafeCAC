<#
.SYNOPSIS
Sign SafeCAC's Windows programs, libraries and installer with its Azure
Artifact Signing certificate profile, timestamped, so Windows shows SafeCAC's
publisher name instead of "Unknown publisher" (docs/releasing.md).

.EXAMPLE
pwsh scripts/windows/sign.ps1 target\release\pqbridge.exe target\release\pqksp.dll

.NOTES
Needs PowerShell 7, an Azure sign-in that holds the Artifact Signing
Certificate Profile Signer role on the profile (azure/login in the Release
workflow, az login on a PC), and:
  SAFECAC_SIGNING_ENDPOINT  the account's regional endpoint, such as https://eus.codesigning.azure.net
  SAFECAC_SIGNING_ACCOUNT   the Artifact Signing account
  SAFECAC_SIGNING_PROFILE   its certificate profile
Inno Setup runs it too, for Setup and its uninstaller (installer/windows/safecac.iss).
#>
param(
  [Parameter(Mandatory = $true, ValueFromRemainingArguments = $true)]
  [string[]] $Files
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# The module azure/artifact-signing-action uses, at the version it pins.
$module = 'ArtifactSigning'
$version = '0.1.22'

foreach ($name in 'SAFECAC_SIGNING_ENDPOINT', 'SAFECAC_SIGNING_ACCOUNT', 'SAFECAC_SIGNING_PROFILE') {
  if (-not [Environment]::GetEnvironmentVariable($name)) { throw "$name is not set (docs/releasing.md)" }
}
if (-not (Get-Module -ListAvailable -Name $module | Where-Object { $_.Version -eq [version]$version })) {
  Install-Module -Name $module -RequiredVersion $version -Repository PSGallery -Scope CurrentUser -Force
}
Import-Module -Name $module -RequiredVersion $version

# The signing tools go by a file's extension. A file Inno Setup hands over
# under another name (its uninstaller, as a .tmp) is signed as a copy.
$paths = @()
$copies = @{}
foreach ($file in $Files) {
  $path = (Resolve-Path -LiteralPath $file).ProviderPath
  if ([IO.Path]::GetExtension($path) -notin '.exe', '.dll') {
    $copy = Join-Path ([IO.Path]::GetTempPath()) ('safecac-sign-' + [guid]::NewGuid() + '.exe')
    Copy-Item -LiteralPath $path -Destination $copy
    $copies[$copy] = $path
    $path = $copy
  }
  $paths += $path
}
# As the action passes them; no browser sign-in in a build.
$params = @{
  Endpoint                            = $env:SAFECAC_SIGNING_ENDPOINT
  CodeSigningAccountName              = $env:SAFECAC_SIGNING_ACCOUNT
  CertificateProfileName              = $env:SAFECAC_SIGNING_PROFILE
  Files                               = $paths -join ','
  FileDigest                          = 'SHA256'
  TimestampRfc3161                    = 'http://timestamp.acs.microsoft.com'
  TimestampDigest                     = 'SHA256'
  Description                         = 'SafeCAC'
  DescriptionUrl                      = 'https://safecac.com'
  ExcludeInteractiveBrowserCredential = $true
}
try {
  Invoke-ArtifactSigning @params
  foreach ($path in $paths) {
    $signature = Get-AuthenticodeSignature -LiteralPath $path
    if ($null -eq $signature.SignerCertificate) { throw "$path did not get a signature" }
    if ($signature.Status -ne 'Valid') { Write-Warning "${path}: $($signature.StatusMessage)" }
    Write-Host "Signed $path for $($signature.SignerCertificate.Subject)"
  }
  foreach ($copy in $copies.Keys) { Copy-Item -LiteralPath $copy -Destination $copies[$copy] -Force }
} finally {
  foreach ($copy in $copies.Keys) { Remove-Item -LiteralPath $copy -ErrorAction SilentlyContinue }
}
