<#
.SYNOPSIS
Build the SafeCAC key storage provider for 64-bit and 32-bit Windows, check
both DLLs, sign them if asked, and package them with the installer.

.DESCRIPTION
Builds pqksp.dll and pqksp-setup.exe for x86_64-pc-windows-msvc and
i686-pc-windows-msvc, checks that each DLL is built for the right machine
and exports GetKeyStorageInterface by its plain name (pqksp-setup check-dll),
signs them with Authenticode when -CertThumbprint is given, and leaves:

  dist\windows\safecac-ksp\                 pqksp.dll, pqksp-setup.exe, install.ps1
  dist\windows\safecac-ksp\x86\             the 32-bit pqksp.dll and pqksp-setup.exe
  dist\windows\safecac-ksp-<version>.zip    the same, zipped

Needs Rust (rustup) and the Visual Studio Build Tools with the C++ workload.
Signing needs signtool.exe from the Windows SDK.

.PARAMETER CertThumbprint
SHA-1 thumbprint of a code signing certificate in CurrentUser\My or
LocalMachine\My. Without it the files are not signed.

.PARAMETER TimestampUrl
RFC 3161 timestamp server for the signatures.

.PARAMETER NoX86
Build the 64-bit provider only.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File scripts\windows\build.ps1
#>
[CmdletBinding()]
param(
    [string]$CertThumbprint,
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [switch]$NoX86
)

$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot '..\..')
Set-Location $root

function Invoke-Checked([string]$what, [scriptblock]$command) {
    & $command
    if ($LASTEXITCODE -ne 0) { throw "$what failed (exit code $LASTEXITCODE)" }
}

$version = (Select-String -Path Cargo.toml -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1).Matches[0].Groups[1].Value
$targets = @(@{ Triple = 'x86_64-pc-windows-msvc'; Folder = '' })
if (-not $NoX86) { $targets += @{ Triple = 'i686-pc-windows-msvc'; Folder = 'x86' } }

Invoke-Checked 'rustup target add' { rustup target add ($targets | ForEach-Object { $_.Triple }) }
foreach ($t in $targets) {
    Write-Host "Building $($t.Triple)"
    Invoke-Checked "cargo build ($($t.Triple))" { cargo build --release -p pqksp --target $t.Triple }
}

$dist = Join-Path $root 'dist\windows'
$package = Join-Path $dist 'safecac-ksp'
if (Test-Path $package) { Remove-Item -Recurse -Force $package }
New-Item -ItemType Directory -Force $package | Out-Null
$files = @()
foreach ($t in $targets) {
    $to = if ($t.Folder) { Join-Path $package $t.Folder } else { $package }
    New-Item -ItemType Directory -Force $to | Out-Null
    foreach ($name in 'pqksp.dll', 'pqksp-setup.exe') {
        Copy-Item (Join-Path $root "target\$($t.Triple)\release\$name") $to
        $files += Join-Path $to $name
    }
}
Copy-Item (Join-Path $PSScriptRoot 'install.ps1') $package

# A DLL for the wrong machine, or with a decorated export, would register
# but never load.
$setup = Join-Path $package 'pqksp-setup.exe'
foreach ($dll in $files | Where-Object { $_ -like '*.dll' }) {
    Invoke-Checked "check-dll $dll" { & $setup check-dll $dll }
}

if ($CertThumbprint) {
    $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
    if (-not $signtool) {
        $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
    }
    if (-not $signtool) { throw 'signtool.exe not found; install the Windows SDK' }
    Invoke-Checked 'signtool sign' { & $signtool sign /sha1 $CertThumbprint /fd SHA256 /tr $TimestampUrl /td SHA256 $files }
    Invoke-Checked 'signtool verify' { & $signtool verify /pa $files }
} else {
    Write-Host 'Not signed (no -CertThumbprint).'
}

$zip = Join-Path $dist "safecac-ksp-$version.zip"
if (Test-Path $zip) { Remove-Item -Force $zip }
Compress-Archive -Path (Join-Path $package '*') -DestinationPath $zip
Write-Host "Done: $package"
Write-Host "      $zip"
