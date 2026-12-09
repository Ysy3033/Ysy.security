# =========================================================
#  Ysy.security - verificação profunda (rootkits e boot)
#  Chamado pela varredura completa e pelo Ysy.Scan.ps1.
#  Retorna objetos: Kind, Severity, Path, Detail.
# =========================================================

function Invoke-YsyRootkitCheck {
  param(
    [string]$StateDir = (Join-Path $env:LOCALAPPDATA 'Ysy'),
    [switch]$SkipBootSector
  )

  $find = New-Object System.Collections.ArrayList
  if (-not (Test-Path $StateDir)) { New-Item -ItemType Directory -Force $StateDir | Out-Null }

  # 1. processos ocultos: três visões do mesmo kernel; quem falta em uma está escondido
  $psIds = @{}
  foreach ($p in [System.Diagnostics.Process]::GetProcesses()) { $psIds[$p.Id] = $p.ProcessName }
  $wmiIds = @{}
  foreach ($p in (Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) { $wmiIds[[int]$p.ProcessId] = $p.Name }
  foreach ($id in $psIds.Keys) {
    if ($id -gt 4 -and -not $wmiIds.ContainsKey([int]$id)) {
      [void]$find.Add([pscustomobject]@{
        Kind = 'Rootkit.ProcessoOculto'; Severity = 'high'; Path = $psIds[$id]
        Detail = ('pid {0} existe para o .NET mas não para o WMI' -f $id)
      })
    }
  }

  # 2. drivers de kernel em execução: sem arquivo, fora do system32 ou sem assinatura
  $drivers = @(Get-CimInstance Win32_SystemDriver -ErrorAction SilentlyContinue | Where-Object { $_.State -eq 'Running' -and $_.PathName })
  foreach ($d in $drivers) {
    $path = $d.PathName -replace '^\\\?\?\\', ''
    if ($path -match '^system32\\') { $path = Join-Path $env:SystemRoot $path }
    if (-not (Test-Path -LiteralPath $path)) {
      [void]$find.Add([pscustomobject]@{ Kind = 'Rootkit.DriverFantasma'; Severity = 'high'; Path = $d.Name; Detail = ('driver em execução sem arquivo: {0}' -f $d.PathName) })
      continue
    }
    $sig = $null
    try { $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop } catch {}
    $signed = ($sig -and $sig.Status -eq 'Valid')
    if ($path -notmatch '^[A-Z]:\\Windows\\System32\\') {
      if ($signed) {
        [void]$find.Add([pscustomobject]@{ Kind = 'Rootkit.DriverForaDoSistema'; Severity = 'info'; Path = $path; Detail = ('driver {0} assinado, carregado fora do system32' -f $d.Name) })
      } else {
        [void]$find.Add([pscustomobject]@{ Kind = 'Rootkit.DriverForaDoSistema'; Severity = 'high'; Path = $path; Detail = ('driver {0} sem assinatura, carregado fora do system32' -f $d.Name) })
      }
    }
    if ($sig -and $sig.Status -eq 'NotSigned') {
      [void]$find.Add([pscustomobject]@{ Kind = 'Rootkit.DriverSemAssinatura'; Severity = 'medium'; Path = $path; Detail = ('driver {0} sem assinatura digital' -f $d.Name) })
    }
  }

  # 3. setor de boot: baseline na primeira execução; depois, só mudança vira notícia
  if (-not $SkipBootSector) {
    $basePath = Join-Path $StateDir 'bootsector.json'
    $base = @{}
    if (Test-Path $basePath) {
      try {
        $j = Get-Content $basePath -Raw | ConvertFrom-Json
        foreach ($p in $j.PSObject.Properties) { $base[$p.Name] = [string]$p.Value }
      } catch {}
    }
    $now = @{}
    foreach ($disk in @(Get-CimInstance Win32_DiskDrive -ErrorAction SilentlyContinue | Where-Object { $_.MediaType -match 'Fixed' })) {
      $dev = '\\.\PhysicalDrive' + [int]$disk.Index
      try {
        $fs = [System.IO.File]::Open($dev, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
          $buf = New-Object byte[] 512
          [void]$fs.Read($buf, 0, 512)
        } finally { $fs.Dispose() }
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $now[$dev] = -join ($sha.ComputeHash($buf) | ForEach-Object { $_.ToString('x2') })
      } catch {}
    }
    foreach ($k in $now.Keys) {
      if ($base.ContainsKey($k) -and $base[$k] -ne $now[$k]) {
        [void]$find.Add([pscustomobject]@{ Kind = 'Boot.SetorMudou'; Severity = 'critical'; Path = $k; Detail = 'setor de boot mudou desde a última verificação (possível bootkit)' })
      }
    }
    if ($now.Count -gt 0) { $now | ConvertTo-Json | Set-Content -Encoding UTF8 $basePath }
    if (-not (Test-Path $basePath) -or $base.Count -eq 0) {
      [void]$find.Add([pscustomobject]@{ Kind = 'Boot.Baseline'; Severity = 'info'; Path = ''; Detail = ('baseline do setor de boot salvo ({0} disco(s))' -f $now.Count) })
    }
  }

  # 4. serviços (userland ou kernel) apontando para pasta de usuário
  $svcs = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.PathName -match '\\AppData\\|\\Windows\\Temp\\|\\Users\\Public\\' })
  foreach ($s in $svcs) {
    [void]$find.Add([pscustomobject]@{ Kind = 'Persistência.ServiçoForaDoSistema'; Severity = 'medium'; Path = $s.PathName; Detail = ('serviço {0} aponta para pasta de usuário' -f $s.Name) })
  }

  return @($find)
}
