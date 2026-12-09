# =========================================================
#  Ysy.security - instalação do minifiltro
#  Precisa de administrador. Veja LEIA-ME.md para compilar.
# =========================================================
param(
  [string]$SysPath = (Join-Path $PSScriptRoot 'x64\Release\YsyFilter.sys'),
  [switch]$Load
)
$ErrorActionPreference = 'Stop'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'rode como administrador' }
if (-not (Test-Path -LiteralPath $SysPath)) { throw ("YsyFilter.sys não encontrado em {0} - compile primeiro (LEIA-ME.md)" -f $SysPath) }

$dest = Join-Path $env:SystemRoot 'System32\drivers\YsyFilter.sys'
Copy-Item -LiteralPath $SysPath -Destination $dest -Force
'copiado: ' + $dest

# serviço de driver de filesystem
sc.exe create YsyFilter type= filesys start= demand binPath= $dest error= normal | Out-Null
if ($LASTEXITCODE -ne 0) {
  sc.exe config YsyFilter binPath= $dest start= demand | Out-Null
}

# instância do minifiltro (altitude na faixa de monitor de atividade)
$svc = 'HKLM:\SYSTEM\CurrentControlSet\Services\YsyFilter'
Set-ItemProperty -Path $svc -Name Group -Value 'FSFilter Activity Monitor' -ErrorAction SilentlyContinue
Set-ItemProperty -Path $svc -Name DependOnService -Value @('FltMgr') -ErrorAction SilentlyContinue
New-Item -Path "$svc\Instances" -Force | Out-Null
Set-ItemProperty -Path "$svc\Instances" -Name DefaultInstance -Value 'YsyFilter Instance'
New-Item -Path "$svc\Instances\YsyFilter Instance" -Force | Out-Null
Set-ItemProperty -Path "$svc\Instances\YsyFilter Instance" -Name Altitude -Value '370080'
Set-ItemProperty -Path "$svc\Instances\YsyFilter Instance" -Name Flags -Value 0 -Type DWord
'instância registrada (altitude 370080)'

if ($Load) {
  fltmc load YsyFilter
  fltmc filters
}
