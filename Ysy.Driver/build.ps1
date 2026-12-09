# =========================================================
#  Ysy.security - compila o minifiltro
#  Precisa do WDK (headers/km) + Visual Studio com cl.exe.
# =========================================================
param([switch]$Keep)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot

# Visual Studio
$vswhere = 'C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $vswhere)) { throw 'vswhere não encontrado - instale o Visual Studio Build Tools' }
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (-not $vs) { throw 'Visual Studio com C++ não encontrado' }
$vcvars = Join-Path $vs 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) { throw ('vcvars64.bat não encontrado: ' + $vcvars) }

# WDK
$kits = 'C:\Program Files (x86)\Windows Kits\10'
$ver = Get-ChildItem (Join-Path $kits 'Include') -Directory -ErrorAction SilentlyContinue |
       Where-Object { Test-Path (Join-Path $_.FullName 'km\fltKernel.h') } |
       Sort-Object Name -Descending | Select-Object -First 1
if (-not $ver) { throw 'WDK de kernel não encontrado (fltKernel.h) - instale o Windows Driver Kit' }
$kmInc     = Join-Path $ver.FullName 'km'
$sharedInc = Join-Path $ver.FullName 'shared'
$libDir    = Join-Path $kits ('Lib\' + $ver.Name + '\km\x64')
if (-not (Test-Path $libDir)) { throw ('libs de kernel ausentes: ' + $libDir) }

$out = Join-Path $here 'x64\Release'
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
New-Item -ItemType Directory -Force $out | Out-Null

$cmd = @"
@echo off
call "$vcvars" >nul
cd /d "$here"
cl /nologo /c /kernel /GS- /Gs9999999 /Zl /W4 /WX- /Gm- /D_WIN64 /D_AMD64_ /DNT=1 /I"$kmInc" /I"$sharedInc" /Fo"$out\YsyFilter.obj" YsyFilter.c
if errorlevel 1 exit /b 1
link /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:GsDriverEntry /OUT:"$out\YsyFilter.sys" /INCREMENTAL:NO /OPT:REF /OPT:ICF "$out\YsyFilter.obj" "$libDir\FltMgr.lib" "$libDir\BufferOverflowK.lib" "$libDir\ntstrsafe.lib" "$libDir\ntoskrnl.lib" "$libDir\hal.lib" "$libDir\wmilib.lib"
"@
$bat = Join-Path $env:TEMP 'ysy-build.cmd'
Set-Content -Encoding ASCII -Path $bat -Value $cmd
cmd /c $bat
if ($LASTEXITCODE -ne 0) { throw ('build falhou (código ' + $LASTEXITCODE + ') - veja ' + $bat) }
Get-Item (Join-Path $out 'YsyFilter.sys') | Select-Object FullName, Length
if (-not $Keep) { Remove-Item $bat -Force }
