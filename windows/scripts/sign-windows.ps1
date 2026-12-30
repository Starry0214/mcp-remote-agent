#Requires -Version 5.1
<#
.SYNOPSIS
  Authenticode sign and verify McpAgent.App.exe using caller-supplied PFX.
  Never hardcodes certificates or passwords.
#>
param(
  [Parameter(Mandatory=$true)][string]$TargetExe,
  [string]$PfxPath = $env:MCP_SIGN_PFX_PATH,
  [string]$PfxPassword = $env:MCP_SIGN_PFX_PASSWORD,
  [string]$TimestampUrl = "http://timestamp.digicert.com",
  [switch]$VerifyOnly
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path $TargetExe)) {
  throw "Target file not found: $TargetExe"
}

$signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
if (-not $signtool) {
  throw "signtool.exe not found. Install Windows 10/11 SDK."
}

if (-not $VerifyOnly) {
  if ([string]::IsNullOrWhiteSpace($PfxPath) -or -not (Test-Path $PfxPath)) {
    throw "PFX file path missing. Pass -PfxPath or set MCP_SIGN_PFX_PATH."
  }
  if ([string]::IsNullOrWhiteSpace($PfxPassword)) {
    throw "PFX password missing. Pass -PfxPassword or set MCP_SIGN_PFX_PASSWORD."
  }
  Write-Host "==> Signing $TargetExe..."
  & $signtool.Source sign /f $PfxPath /p $PfxPassword /fd SHA256 /tr $TimestampUrl /td SHA256 $TargetExe
  if ($LASTEXITCODE -ne 0) { throw "signtool sign failed ($LASTEXITCODE)" }
}

Write-Host "==> Verifying Authenticode signature..."
& $signtool.Source verify /pa /v $TargetExe
if ($LASTEXITCODE -ne 0) { throw "signtool verify failed ($LASTEXITCODE)" }
Write-Host "==> Signature valid."
