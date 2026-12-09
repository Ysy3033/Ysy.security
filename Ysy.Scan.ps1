# =========================================================
#  Ysy.security — verificação headless (agendada)
#  Uso: powershell -NoProfile -ExecutionPolicy Bypass -File Ysy.Scan.ps1
#
#  Usa o mesmo motor de veredito da interface (Ysy.Detect.ps1):
#  nada é marcado por um padrão só. Sinais somam, contexto desconta
#  e um sinal isolado nunca passa de "baixo".
# =========================================================
param([string]$Path)
$ErrorActionPreference = 'Continue'
$AppRoot       = Split-Path -Parent $MyInvocation.MyCommand.Path
$QuarantineDir = Join-Path $AppRoot 'quarantine'
$LogDir        = Join-Path $AppRoot 'logs'
$LogFile       = Join-Path $LogDir 'ysy.log'
foreach ($d in @($QuarantineDir, $LogDir)) { if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force $d | Out-Null } }

function Write-Log([string]$t) {
  Add-Content -LiteralPath $LogFile -Value ('{0}  [scheduled]  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $t) -Encoding UTF8
}

. (Join-Path $AppRoot 'Ysy.Detect.ps1')

try { $sig = Get-Content (Join-Path $AppRoot 'signatures.json') -Raw | ConvertFrom-Json } catch { $sig = $null }
$hashes = @{}
if ($sig -and $sig.known_hashes) { foreach ($p in $sig.known_hashes.PSObject.Properties) { $hashes[$p.Name.ToLower()] = $p.Value } }
$maxMB = 200
if ($sig -and $sig.max_file_mb) { $maxMB = [int]$sig.max_file_mb }
$maxBytes = [int64]$maxMB * 1MB
$skip = @('Windows','WinSxS','$Recycle.Bin','System Volume Information','WindowsApps','node_modules','.git','quarantine')
if ($sig -and $sig.skip_dirs) { $skip += @($sig.skip_dirs) }
$skipRx = ($skip | ForEach-Object { '\\' + [regex]::Escape($_) + '\\' }) -join '|'
$allow = @()
if ($sig -and $sig.allow_paths) { $allow = @($sig.allow_paths) }

$sevRank = @{ low = 1; medium = 2; high = 3; critical = 4 }

function Test-Allowed([string]$path) {
  foreach ($a in $allow) { if ($a -and ($path -like $a)) { return $true } }
  return $false
}

function Read-Head([string]$path, [int]$limit) {
  try {
    $fs = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
      $buf = New-Object byte[] $limit
      $n = $fs.Read($buf, 0, $limit)
      if ($n -le 0) { return '' }
      return [System.Text.Encoding]::UTF8.GetString($buf, 0, $n)
    } finally { $fs.Dispose() }
  } catch { return '' }
}

function Get-Entropy([string]$path, [int]$limit) {
  try {
    $fs = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    try {
      $buf = New-Object byte[] $limit
      $n = $fs.Read($buf, 0, $limit)
      if ($n -le 0) { return 0 }
      $counts = New-Object int[] 256
      for ($i = 0; $i -lt $n; $i++) { $counts[$buf[$i]]++ }
      $e = 0.0
      for ($i = 0; $i -lt 256; $i++) {
        if ($counts[$i] -gt 0) { $p = $counts[$i] / $n; $e -= $p * [math]::Log($p, 2) }
      }
      return [math]::Round($e, 2)
    } finally { $fs.Dispose() }
  } catch { return 0 }
}

# aviso nativo do Windows (balão na bandeja) quando aparece algo grave
function Show-Balloon([string]$title, [string]$text, [string]$level) {
  try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $ico = [System.Drawing.SystemIcons]::Shield
    if ($level -eq 'critical') { $ico = [System.Drawing.SystemIcons]::Error }
    elseif ($level -eq 'safe')  { $ico = [System.Drawing.SystemIcons]::Information }
    $ni = New-Object System.Windows.Forms.NotifyIcon
    $ni.Icon = $ico
    $ni.BalloonTipTitle = $title
    $ni.BalloonTipText  = $text
    $ni.BalloonTipIcon  = [System.Windows.Forms.ToolTipIcon]::Warning
    if ($level -eq 'safe') { $ni.BalloonTipIcon = [System.Windows.Forms.ToolTipIcon]::Information }
    $ni.Visible = $true
    $ni.ShowBalloonTip(8000)
    Start-Sleep -Milliseconds 8500
    $ni.Visible = $false
    $ni.Dispose()
  } catch {}
}

$u = $env:USERPROFILE
$SingleFile = ''
$targets = @("$u\Desktop", "$u\Downloads", $env:TEMP,
             "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
             "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")
if ($Path -and (Test-Path -LiteralPath $Path)) {
  $full = [System.IO.Path]::GetFullPath((Get-Item -LiteralPath $Path).FullName)
  if (Test-Path -LiteralPath $full -PathType Leaf) { $SingleFile = $full; $targets = @((Split-Path $full -Parent)) }
  else { $targets = @($full) }
}
$targets = @($targets | Where-Object { $_ -and (Test-Path $_) } |
             ForEach-Object { [System.IO.Path]::GetFullPath($_).TrimEnd('\') } | Select-Object -Unique)

Write-Log 'verificação agendada iniciada'
$count   = 0
$threats = 0
$maxSev  = 'safe'
$maxRank = 0

foreach ($t in $targets) {
  $stack = New-Object System.Collections.Stack
  $stack.Push($t)
  while ($stack.Count -gt 0) {
    $di = $null
    try { $di = New-Object System.IO.DirectoryInfo ([string]$stack.Pop()) } catch { continue }

    $files = @()
    try { $files = @($di.EnumerateFiles()) } catch { $files = @() }
    foreach ($f in $files) {
      if ($SingleFile -and $f.FullName -ne $SingleFile) { continue }
      if ($f.Length -gt $maxBytes) { continue }
      if ($f.FullName -match $skipRx) { continue }
      if ($f.FullName.StartsWith($AppRoot, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
      if ($allow.Count -gt 0 -and (Test-Allowed $f.FullName)) { continue }
      $count++

      $hash = $null
      try { $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch { }

      if ($hash -and $hashes.ContainsKey($hash)) {
        $label = [string]$hashes[$hash]
        $threats++
        if (4 -gt $maxRank) { $maxRank = 4; $maxSev = 'critical' }
        $id = [guid]::NewGuid().ToString('N')
        $dest = Join-Path $QuarantineDir ($id + '.q')
        try {
          Move-Item -LiteralPath $f.FullName -Destination $dest -Force -ErrorAction Stop
          @{ id = $id; original = $f.FullName; threat = $label; date = (Get-Date).ToString('s') } |
            ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $QuarantineDir ($id + '.json'))
          Write-Log ('quarentenado: {0} [{1}] sev=critical' -f $f.FullName, $label)
        } catch {
          Write-Log ('falha ao quarentenar: ' + $f.FullName)
        }
        continue
      }

      $ext = ''
      try { $ext = [System.IO.Path]::GetExtension($f.Name).ToLower() } catch {}

      $head = ''
      $entropy = 0
      $sigStatus = ''
      if ($ext -match '^\.(ps1|vbs|vbe|bat|cmd|js|jse|wsf|hta|py|sh|psm1|psd1)$' -and $f.Length -lt 2MB) {
        $head = Read-Head $f.FullName 65536
      }
      if ($ext -match '^\.(exe|dll|scr|sys|ocx)$' -and $f.Length -gt 8192) {
        $entropy = Get-Entropy $f.FullName 32768
        if ($entropy -ge 7.2) {
          try { $sigStatus = [string](Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction Stop).Status } catch { $sigStatus = '' }
        }
      }

      $v = Get-YsyVerdict -Path $f.FullName -Name $f.Name -Length $f.Length -Head $head -Entropy $entropy -SignatureStatus $sigStatus
      if ($v.Severity -eq 'safe') { continue }

      $threats++
      if ($sevRank[$v.Severity] -gt $maxRank) { $maxRank = $sevRank[$v.Severity]; $maxSev = $v.Severity }
      Write-Log ('ameaça: {0} [{1}] sev={2} score={3} — {4}' -f $f.FullName, $v.Label, $v.Severity, $v.Score, $v.Reasons)
    }

    try {
      foreach ($d in $di.EnumerateDirectories()) {
        if ($d.FullName -match $skipRx) { continue }
        $stack.Push($d.FullName)
      }
    } catch {}
  }
}

# processos rodando de pasta temporária / downloads
$procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path })
foreach ($proc in $procs) {
  try {
    $ph = (Get-FileHash -LiteralPath $proc.Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
    if ($hashes.ContainsKey($ph)) {
      $threats++
      if (4 -gt $maxRank) { $maxRank = 4; $maxSev = 'critical' }
      Write-Log ('processo malicioso em execução: {0} [{1}]' -f $proc.Path, $hashes[$ph])
      continue
    }
    $ext = ''
    try { $ext = [System.IO.Path]::GetExtension($proc.Path).ToLower() } catch {}
    $sigStatus = ''
    if ($ext -match '^\.(exe|dll|sys|scr|ocx)$') {
      try { $sigStatus = [string](Get-AuthenticodeSignature -LiteralPath $proc.Path -ErrorAction Stop).Status } catch { $sigStatus = '' }
    }
    $v = Get-YsyVerdict -Path $proc.Path -Name $proc.Name -Kind 'process' -SignatureStatus $sigStatus
    if ($v.Severity -in @('high', 'critical')) {
      $threats++
      if ($sevRank[$v.Severity] -gt $maxRank) { $maxRank = $sevRank[$v.Severity]; $maxSev = $v.Severity }
      Write-Log ('processo suspeito: {0} [{1}] sev={2} — {3}' -f $proc.Path, $v.Label, $v.Severity, $v.Reasons)
    }
  } catch {}
}

# rootkits e setor de boot
$rkModule = Join-Path $AppRoot 'Ysy.Rootkit.ps1'
if (Test-Path $rkModule) {
  . $rkModule
  foreach ($r in @(Invoke-YsyRootkitCheck -StateDir (Join-Path $env:LOCALAPPDATA 'Ysy'))) {
    if ($r.Severity -eq 'info') { Write-Log ('deep: ' + $r.Detail); continue }
    $threats++
    if ($sevRank[$r.Severity] -gt $maxRank) { $maxRank = $sevRank[$r.Severity]; $maxSev = $r.Severity }
    Write-Log ('deep: {0} [{1}] sev={2} — {3}' -f $r.Path, $r.Kind, $r.Severity, $r.Detail)
  }
}

$summary = 'verificação agendada concluída: {0} arquivos, {1} ameaças, risco máximo {2}' -f $count, $threats, $maxSev
Write-Log $summary

if ($threats -gt 0) {
  Show-Balloon 'Ysy.security — atenção' ('{0} ameaça(s) encontradas · maior risco: {1}' -f $threats, $maxSev) $maxSev
} else {
  Show-Balloon 'Ysy.security — protegido' ('{0} arquivos verificados · nada suspeito' -f $count) 'safe'
}
