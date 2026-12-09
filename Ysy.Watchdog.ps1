# =========================================================
#  Ysy.security - watchdog de autoproteção
#  Roda escondido ao lado do guard. Se o guard morrer SEM
#  pedir (não existe watchdog.stop), ele religa.
# =========================================================
param([string]$Launcher)

$dir   = Join-Path $env:LOCALAPPDATA 'Ysy'
$guard = Join-Path $dir 'guard.pid'
$stop  = Join-Path $dir 'watchdog.stop'
$tries = 0

while ($true) {
  Start-Sleep -Seconds 2
  if (Test-Path $stop) { break }

  $alvo = 0
  try { $alvo = [int]((Get-Content $guard -Raw).Trim()) } catch {}
  $vivo = $false
  if ($alvo -gt 0) { $vivo = [bool](Get-Process -Id $alvo -ErrorAction SilentlyContinue) }
  if ($vivo) { $tries = 0; continue }

  # reinicia no máximo 3 vezes seguidas; depois espera alguém escrever um pid novo
  if ($tries -ge 3) { continue }
  $tries++
  try { Start-Process wscript.exe -ArgumentList ('"{0}"' -f $Launcher) -WindowStyle Hidden } catch {}
  Start-Sleep -Seconds 8
}
