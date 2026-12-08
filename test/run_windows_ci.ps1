# Shared Windows CI steps: Lua unit tests, libecho CTest, and an MSVC
# compile check of the framing header.  Building evil.dll and running
# tshark E2E need Wireshark development libraries that are not shipped as
# a Windows package comparable to Linux wireshark-dev; those stay on the
# Linux jobs (see readme).
#
# SPDX-License-Identifier: GPL-2.0-or-later
$ErrorActionPreference = "Stop"
$Root = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $Root

function Find-Lua {
  foreach ($c in @("lua54", "lua53", "lua", "lua5.4", "lua5.3")) {
    $cmd = Get-Command $c -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
  }
  return $null
}

Write-Host "=== Lua unit tests ==="
$Lua = Find-Lua
if (-not $Lua) {
  throw "No Lua interpreter on PATH (tried lua54/lua53/lua/lua5.4/lua5.3)"
}
Write-Host "Using Lua interpreter: $Lua"
& $Lua lua/test_pdu_framing.lua
if ($LASTEXITCODE -ne 0) { throw "test_pdu_framing.lua failed" }
& $Lua lua/test_config.lua
if ($LASTEXITCODE -ne 0) { throw "test_config.lua failed" }
& $Lua lua/test_port_pref.lua
if ($LASTEXITCODE -ne 0) { throw "test_port_pref.lua failed" }

Write-Host "=== libecho build + CTest ==="
if (-not (Test-Path "libecho/build")) {
  throw "libecho/build missing; configure cmake before calling this script"
}
cmake --build libecho/build --config Release
if ($LASTEXITCODE -ne 0) { throw "libecho build failed" }
Copy-Item libecho/test/config.xml libecho/build/ -Force
Copy-Item libecho/test/test.proto libecho/build/ -Force
if (Test-Path libecho/build/Release) {
  Copy-Item libecho/test/config.xml libecho/build/Release/ -Force
  Copy-Item libecho/test/test.proto libecho/build/Release/ -Force
}
ctest --test-dir libecho/build -C Release --output-on-failure
if ($LASTEXITCODE -ne 0) { throw "libecho ctest failed" }

Write-Host "=== MSVC compile check: evil_framing.h ==="
$OutDir = Join-Path $Root "build_evil_windows"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$Stub = Join-Path $OutDir "framing_smoke.c"
@"
#include <stdio.h>
#include <stdint.h>
#include "evil_framing.h"
int main(void) {
    uint32_t total = 0;
    if (!evil_pdu_try_len(2, &total)) return 1;
    if (total != 6) return 2;
    if (evil_pdu_try_len(1, &total)) return 3;
    if (evil_pdu_try_len(0xFFFFFFFFu, &total)) return 4;
    return 0;
}
"@ | Set-Content -Path $Stub -Encoding ASCII

$VsWhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
$Cl = $null
if (Test-Path $VsWhere) {
  $InstallPath = & $VsWhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
  if ($InstallPath) {
    $Msvc = Get-ChildItem "$InstallPath\VC\Tools\MSVC" | Sort-Object Name -Descending | Select-Object -First 1
    if ($Msvc) {
      $Cl = Join-Path $Msvc.FullName "bin\Hostx64\x64\cl.exe"
    }
  }
}
if (-not $Cl -or -not (Test-Path $Cl)) {
  Write-Host "MSVC cl.exe not found; skipping framing smoke compile"
} else {
  Write-Host "Using compiler: $Cl"

  # cl.exe locates the MSVC and Windows SDK (UCRT) headers and libraries
  # through the INCLUDE and LIB environment variables, which are only set
  # by the Visual Studio developer shell (VsDevCmd.bat / vcvars64.bat).
  # A plain pwsh step on the GitHub runner does not have them, so calling
  # cl.exe directly fails with "fatal error C1083: Cannot open include
  # file: 'stdio.h'".  Run the compile and the smoke executable from a
  # small .cmd wrapper that initializes that environment first.
  $VsDevCmd = $null
  $VsDevArgs = ""
  foreach ($cand in @(
      @{ Path = (Join-Path $InstallPath "VC\Auxiliary\Build\vcvars64.bat"); Args = "" },
      @{ Path = (Join-Path $InstallPath "Common7\Tools\VsDevCmd.bat"); Args = " -arch=amd64 -host_arch=amd64" })) {
    if (Test-Path $cand.Path) {
      $VsDevCmd = $cand.Path
      $VsDevArgs = $cand.Args
      break
    }
  }
  if (-not $VsDevCmd) {
    throw "Neither vcvars64.bat nor VsDevCmd.bat found under $InstallPath; cannot set up the MSVC INCLUDE/LIB environment"
  }
  Write-Host "Using VS developer environment: $VsDevCmd"

  $Wrapper = Join-Path $OutDir "run_framing_smoke.cmd"
  $WrapperText = @"
@echo off
call "$VsDevCmd"$VsDevArgs >nul
if errorlevel 1 (
  echo Failed to initialize the Visual Studio developer environment 1>&2
  exit /b 1
)
cd /d "$OutDir"
"$Cl" /nologo /W3 /Fe:framing_smoke.exe /I"$Root\evil" framing_smoke.c
if errorlevel 1 exit /b 1
".\framing_smoke.exe"
exit /b %ERRORLEVEL%
"@
  # cmd.exe wants CRLF line endings in batch files.
  $WrapperText = ($WrapperText -replace "`r?`n", "`r`n") + "`r`n"
  [System.IO.File]::WriteAllText($Wrapper, $WrapperText, [System.Text.Encoding]::ASCII)

  # Run the wrapper by bare file name from its own directory so no quoting
  # of a path (possibly containing spaces) is needed on the cmd.exe line.
  Push-Location $OutDir
  try {
    & cmd.exe /d /c run_framing_smoke.cmd
    $SmokeExit = $LASTEXITCODE
  } finally {
    Pop-Location
  }
  if ($SmokeExit -ne 0) { throw "framing_smoke compile or run failed (exit code $SmokeExit)" }
  Write-Host "framing_smoke.exe OK"
}

Write-Host "=== Attempting standalone evil plugin object compile (best-effort) ==="
Write-Host @"
Windows runners do not provide wireshark-dev / libwireshark import libraries.
Compiling packet-evil.c into evil.dll requires a full Wireshark source build
tree on Windows (see Solution 2 in the readme).  Skipping evil.dll link and
tshark E2E here; Linux CI covers both.
"@

Write-Host "=== Windows CI steps PASSED ==="
