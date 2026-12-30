#Requires -Version 5.1
<#
.SYNOPSIS
  Uninstall McpAgent while keeping redacted audit logs backup.
#>
param(
  [switch]$RemoveData
)

$ErrorActionPreference = "Stop"
$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\McpAgent"
$DataDir = Join-Path $env:LOCALAPPDATA "McpAgent"
$StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\McpAgent"

Get-Process -Name "McpAgent.App" -ErrorAction SilentlyContinue | Stop-Process -Force

Remove-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "McpAgent" -ErrorAction SilentlyContinue
if (Test-Path $StartMenuDir) { Remove-Item -Path $StartMenuDir -Recurse -Force }
if (Test-Path $InstallDir) { Remove-Item -Path $InstallDir -Recurse -Force }

if ($RemoveData -and (Test-Path $DataDir)) {
  Remove-Item -Path $DataDir -Recurse -Force
  Write-Host "==> Removed local data and logs."
} else {
  Write-Host "==> Preserved logs/backups in $DataDir."
}
Write-Host "==> Uninstall complete."
