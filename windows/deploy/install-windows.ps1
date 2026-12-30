#Requires -Version 5.1
<#
.SYNOPSIS
  Per-user Windows installer for McpAgent (no admin required, no Defender exclusions).
#>
param(
  [Parameter(Mandatory=$true)][string]$SourceDir,
  [switch]$AutoStart,
  [switch]$NoLaunch
)

$ErrorActionPreference = "Stop"
$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\McpAgent"
$ExePath = Join-Path $InstallDir "McpAgent.App.exe"
$StartMenuDir = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\McpAgent"
$ShortcutPath = Join-Path $StartMenuDir "McpAgent 控制台.lnk"

if (-not (Test-Path (Join-Path $SourceDir "McpAgent.App.exe"))) {
  throw "McpAgent.App.exe not found in $SourceDir. Build first with windows\scripts\build-windows.ps1."
}

Write-Host "==> Installing McpAgent to $InstallDir (per-user, no elevation)..."
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
Copy-Item -Path (Join-Path $SourceDir "*") -Destination $InstallDir -Recurse -Force

$BundledBash = Join-Path $InstallDir "bash\usr\bin\bash.exe"
if (Test-Path $BundledBash) {
  Write-Host "==> Verified embedded portable Git Bash: $BundledBash"
} elseif (Test-Path (Join-Path $InstallDir "bash\bin\bash.exe")) {
  Write-Host "==> Verified embedded portable Git Bash: $(Join-Path $InstallDir 'bash\bin\bash.exe')"
} else {
  Write-Host "==> Note: embedded bash\usr\bin\bash.exe not found in source package; run_command(shell:'bash') will fall back to system Git Bash if installed."
}

New-Item -ItemType Directory -Force -Path $StartMenuDir | Out-Null
$shell = New-Object -ComObject WScript.Shell
$lnk = $shell.CreateShortcut($ShortcutPath)
$lnk.TargetPath = $ExePath
$lnk.WorkingDirectory = $InstallDir
$lnk.Description = "McpAgent 远程 MCP 控制台"
$lnk.Save()

if ($AutoStart) {
  Set-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -Name "McpAgent" -Value "`"$ExePath`""
  Write-Host "==> Enabled user-visible auto-start (HKCU Run)."
}

if (-not $NoLaunch) {
  Start-Process -FilePath $ExePath -WorkingDirectory $InstallDir
}
Write-Host "==> Installation complete."
