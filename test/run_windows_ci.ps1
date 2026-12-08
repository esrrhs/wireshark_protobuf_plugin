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
  Push-Location $OutDir
  try {
    & $Cl /nologo /W3 /Fe:framing_smoke.exe /I"$Root\evil" framing_smoke.c
    if ($LASTEXITCODE -ne 0) { throw "framing_smoke compile failed" }
    & .\framing_smoke.exe
    if ($LASTEXITCODE -ne 0) { throw "framing_smoke returned $LASTEXITCODE" }
    Write-Host "framing_smoke.exe OK"
  } finally {
    Pop-Location
  }
}

Write-Host "=== Attempting standalone evil plugin object compile (best-effort) ==="
Write-Host @"
Windows runners do not provide wireshark-dev / libwireshark import libraries.
Compiling packet-evil.c into evil.dll requires a full Wireshark source build
tree on Windows (see Solution 2 in the readme).  Skipping evil.dll link and
tshark E2E here; Linux CI covers both.
"@

Write-Host "=== Windows CI steps PASSED ==="
