#Requires -Version 5.1
<#
.SYNOPSIS
  Build McpAgent Windows x64 framework-dependent release (no single-file SFX).
#>
param(
  [string]$Configuration = "Release",
  [string]$OutputDir = "$PSScriptRoot\..\..\dist\windows-agent-x64",
  [string]$GitDir = "",
  [switch]$SkipBashBundle,
  [switch]$FrameworkDependent
)

$ErrorActionPreference = "Stop"
$SlnPath = Resolve-Path "$PSScriptRoot\..\McpAgent\McpAgent.sln"
$AppProj = Resolve-Path "$PSScriptRoot\..\McpAgent\src\McpAgent.App\McpAgent.App.csproj"
$BundleScript = Resolve-Path "$PSScriptRoot\bundle-git-bash.ps1"

Write-Host "==> Running unit tests..."
dotnet test $SlnPath -c $Configuration --nologo
if ($LASTEXITCODE -ne 0) {
  throw "dotnet test failed with exit code $LASTEXITCODE"
}

Write-Host "==> Publishing McpAgent.App (win-x64, non-single-file for low AV false-positive)..."
if (Test-Path -LiteralPath $OutputDir) {
  Remove-Item -LiteralPath $OutputDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$selfContainedArg = if ($FrameworkDependent) { "false" } else { "true" }
dotnet publish $AppProj `
  -c $Configuration `
  -r win-x64 `
  --self-contained $selfContainedArg `
  -p:PublishSingleFile=false `
  -p:PublishReadyToRun=false `
  -o $OutputDir
if ($LASTEXITCODE -ne 0) {
  throw "dotnet publish failed with exit code $LASTEXITCODE"
}

if (-not $SkipBashBundle) {
  Write-Host "==> Bundling portable Git Bash into $OutputDir\bash..."
  & $BundleScript -GitDir $GitDir -TargetDir (Join-Path $OutputDir "bash")
  $bashLic = Join-Path $OutputDir "bash\THIRD_PARTY_LICENSES.txt"
  if (Test-Path $bashLic) {
    Copy-Item $bashLic (Join-Path $OutputDir "THIRD_PARTY_LICENSES.txt") -Force
  }
}

Write-Host "==> Build complete: $OutputDir"
Write-Host "Next: Sign with scripts\sign-windows.ps1 before distributing."
