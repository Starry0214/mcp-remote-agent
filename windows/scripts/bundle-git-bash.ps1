#Requires -Version 5.1
<#
.SYNOPSIS
  Create a slimmed-down portable Git Bash bundle with resolved MSYS2 DLL dependencies.
#>
param(
  [string]$GitDir = "",
  [Parameter(Mandatory=$true)][string]$TargetDir
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($GitDir)) {
  $candidates = @(
    "C:\Program Files\Git",
    "C:\Program Files (x86)\Git",
    (Join-Path $env:LOCALAPPDATA "Programs\Git")
  )
  foreach ($c in $candidates) {
    if (Test-Path (Join-Path $c "usr\bin\bash.exe")) {
      $GitDir = $c
      break
    }
  }
  if ([string]::IsNullOrWhiteSpace($GitDir)) {
    $gitCmd = Get-Command git.exe -ErrorAction SilentlyContinue
    if ($gitCmd) {
      $parent = Split-Path -Parent (Split-Path -Parent $gitCmd.Source)
      if (Test-Path (Join-Path $parent "usr\bin\bash.exe")) {
        $GitDir = $parent
      }
    }
  }
}

if ([string]::IsNullOrWhiteSpace($GitDir) -or -not (Test-Path (Join-Path $GitDir "usr\bin\bash.exe"))) {
  throw "Git for Windows not found. Pass -GitDir <path-to-Git>."
}

$srcBin = Join-Path $GitDir "bin"
$srcUsrBin = Join-Path $GitDir "usr\bin"
$lddExe = Join-Path $srcUsrBin "ldd.exe"

$dstBin = Join-Path $TargetDir "bin"
$dstUsrBin = Join-Path $TargetDir "usr\bin"
$dstEtc = Join-Path $TargetDir "etc"

if (Test-Path $TargetDir) {
  Remove-Item -Path $TargetDir -Recurse -Force
}
New-Item -ItemType Directory -Force -Path $dstBin, $dstUsrBin, $dstEtc | Out-Null

# 1. Entrypoint shims under bin\
foreach ($f in @("bash.exe", "sh.exe")) {
  $p = Join-Path $srcBin $f
  if (Test-Path $p) { Copy-Item $p (Join-Path $dstBin $f) -Force }
}

# 2. Core Unix utilities under usr\bin\
$tools = @(
  "bash.exe", "sh.exe", "ssh.exe", "scp.exe",
  "sed.exe", "grep.exe", "egrep", "fgrep", "awk.exe", "gawk.exe",
  "base64.exe", "cat.exe", "ls.exe", "mkdir.exe", "rm.exe", "cp.exe", "mv.exe",
  "tr.exe", "head.exe", "tail.exe", "find.exe", "xargs.exe",
  "dirname.exe", "basename.exe", "cut.exe", "wc.exe",
  "printf.exe", "echo.exe", "env.exe", "sleep.exe", "sort.exe", "uniq.exe",
  "tee.exe", "touch.exe", "chmod.exe", "date.exe", "mktemp.exe",
  "readlink.exe", "realpath.exe", "which", "cygpath.exe", "uname.exe",
  "test.exe", "true.exe", "false.exe", "stat.exe", "diff.exe", "pwd.exe",
  "expr.exe", "id.exe", "whoami.exe", "hostname.exe"
)

$copiedExes = New-Object System.Collections.Generic.List[string]
foreach ($t in $tools) {
  $p = Join-Path $srcUsrBin $t
  if (Test-Path $p) {
    Copy-Item $p (Join-Path $dstUsrBin $t) -Force
    if ($t.EndsWith(".exe")) {
      $copiedExes.Add((Join-Path $srcUsrBin $t))
    }
  }
}

# 3. Always include core MSYS2 runtime DLLs
$dllSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($core in @("msys-2.0.dll", "msys-iconv-2.dll", "msys-intl-8.dll", "msys-readline8.dll", "msys-ncursesw6.dll", "msys-gcc_s-seh-1.dll")) {
  $p = Join-Path $srcUsrBin $core
  if (Test-Path $p) { [void]$dllSet.Add($core) }
}

# 4. Resolve DLL dependencies using ldd.exe (from usr\bin)
if (Test-Path $lddExe) {
  $batchSize = 20
  for ($i = 0; $i -lt $copiedExes.Count; $i += $batchSize) {
    $end = [Math]::Min($i + $batchSize - 1, $copiedExes.Count - 1)
    $batch = $copiedExes[$i..$end]
    $lines = & $lddExe @batch 2>$null
    foreach ($line in $lines) {
      if ($line -match '=>\s+/usr/bin/([^\s]+)') {
        $dllName = $matches[1]
        if (Test-Path (Join-Path $srcUsrBin $dllName)) {
          [void]$dllSet.Add($dllName)
        }
      }
    }
  }
}

foreach ($dll in $dllSet) {
  $p = Join-Path $srcUsrBin $dll
  if (Test-Path $p) {
    Copy-Item $p (Join-Path $dstUsrBin $dll) -Force
  }
}

# 5. Minimal etc\ files for MSYS2 path mounting and SSH client defaults
foreach ($cfg in @("fstab", "nsswitch.conf", "hosts")) {
  $p = Join-Path $GitDir "etc\$cfg"
  if (Test-Path $p) { Copy-Item $p (Join-Path $dstEtc $cfg) -Force }
}
$srcEtcSsh = Join-Path $GitDir "etc\ssh\ssh_config"
if (Test-Path $srcEtcSsh) {
  $dstEtcSsh = Join-Path $dstEtc "ssh"
  New-Item -ItemType Directory -Force -Path $dstEtcSsh | Out-Null
  Copy-Item $srcEtcSsh (Join-Path $dstEtcSsh "ssh_config") -Force
}

# 6. License notice (Git for Windows / MSYS2 GPLv2 + OpenSSH BSD)
$licSrc = Join-Path $GitDir "LICENSE.txt"
$licDst = Join-Path $TargetDir "THIRD_PARTY_LICENSES.txt"
$header = @"
McpAgent Embedded Portable Git Bash - Third-Party Licenses
==========================================================
This directory bundles a trimmed subset of Git for Windows / MSYS2 / OpenSSH
utilities (bash, sh, ssh, scp, coreutils, grep, sed, awk, findutils, etc.).
Full source code and license terms are available at:
  - Git for Windows: https://gitforwindows.org/
  - MSYS2: https://www.msys2.org/
  - OpenSSH: https://www.openssh.com/

"@
Set-Content -Path $licDst -Value $header -Encoding UTF8
if (Test-Path $licSrc) {
  Get-Content -Path $licSrc -Raw | Add-Content -Path $licDst -Encoding UTF8
}

$totalBytes = (Get-ChildItem -Path $TargetDir -Recurse -File | Measure-Object Length -Sum).Sum
$totalMB = [Math]::Round($totalBytes / 1MB, 2)
Write-Host ("==> Bundled portable Git Bash: {0} ({1} MB, {2} tools, {3} DLLs)" -f $TargetDir, $totalMB, $copiedExes.Count, $dllSet.Count)
