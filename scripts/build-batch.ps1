# Local batch edition for Windows 10/11 x64. Does not install or migrate any apps.
param(
    [ValidatePattern('^[A-Za-z0-9._-]+\.exe$')]
    [string]$OutputName = 'WinAppMigrator-Batch.exe'
)
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path $PSScriptRoot -Parent)
$oldClient = $env:WINAPPMIGRATOR_CLIENT
$oldStub = $env:WINAPPMIGRATOR_INSTALLER_STUB
try {
    cargo build --locked --release -p winappmigrator-installer -p winappmigrator-client
    if ($LASTEXITCODE -ne 0) { throw 'Installer/client build failed.' }
    $env:WINAPPMIGRATOR_INSTALLER_STUB = Join-Path $PWD 'target\release\winappmigrator-installer.exe'
    # Both user PCs run Windows 11; this embeds the native x64 client, not the Win7 client.
    $env:WINAPPMIGRATOR_CLIENT = Join-Path $PWD 'target\release\winappmigrator-client.exe'
    cargo build --locked --release -p winappmigrator-gui
    if ($LASTEXITCODE -ne 0) { throw 'GUI build failed.' }
    $destination = Join-Path (Join-Path $PWD 'dist') $OutputName
    New-Item -ItemType Directory -Force (Split-Path $destination) | Out-Null
    Copy-Item 'target\release\winappmigrator.exe' $destination
    Get-FileHash -Algorithm SHA256 $destination
} finally {
    $env:WINAPPMIGRATOR_CLIENT = $oldClient
    $env:WINAPPMIGRATOR_INSTALLER_STUB = $oldStub
    Pop-Location
}
