# =====================================================================
#  Ysy.security - motor de veredito (fonte única de verdade)
#  Usado pela interface (runspace de varredura) e pelo Ysy.Scan.ps1.
#
#  A ideia: um padrão sozinho não é vírus. O que pesa é a combinação -
#  quantos sinais independentes o arquivo apresenta, de onde ele veio,
#  se está assinado e o que ele faz com o que baixa.
#
#  Nada aqui decide sozinho. Tudo soma, tudo desconta, e o corte final
#  é por faixa. Um sinal isolado nunca passa de "baixo".
# =====================================================================

# --- regras de comportamento: cada uma pesa, nada decide sozinho
$script:YsyRules = @(
  @{ K = 'shell_remoto'; W = 70; L = 'Backdoor.Shell';
     Rx = 'mimikatz|meterpreter|metasploit|cobaltstrike|reverse\s*_?shell|nc\.exe\s+-e|netcat\s+-e|socat\s+.*exec' }
  @{ K = 'ransom';       W = 70; L = 'Ransomware';
     Rx = 'your files (have|were) (been )?encrypted|all your files (are )?encrypted|decrypt.{0,24}bitcoin|readme_for_decrypt|cryptolocker|wannacry|lockbit|\bryuk\b' }
  @{ K = 'defesa_off';   W = 60; L = 'Evasão.Defesas';
     Rx = 'amsiinitfailed|amsi\.dll|Set-MpPreference.{0,60}(Disable|Exclusion)|netsh\s+advfirewall\s+set.*state\s+off|vssadmin\s+delete\s+shadows|bcdedit.{0,40}recoveryenabled\s+no' }
  @{ K = 'inject';       W = 30; L = 'Injector.Processo';
     Rx = 'VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|SetThreadContext|QueueUserAPC' }
  @{ K = 'keylog';       W = 28; L = 'Spyware.Keylogger';
     Rx = 'GetAsyncKeyState|WH_KEYBOARD_LL|SetWindowsHookEx.{0,80}(KEYBOARD|WH_)|keylog' }
  @{ K = 'exec_chain';   W = 30; L = 'Trojan.Dropper';
     Rx = '(DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|Start-BitsTransfer|iwr\s|wget\s|curl\s|WebClient|https?://).{0,240}\b(IEX|Invoke-Expression|Start-Process|iex)\b|\b(IEX|Invoke-Expression)\b.{0,240}(DownloadString|DownloadFile|Invoke-WebRequest|WebClient|https?://)' }
  @{ K = 'base64_exec';  W = 34; L = 'Ofuscado.Base64';
     Rx = 'FromBase64String.{0,120}(IEX|Invoke-Expression|Start-Process)|-[Ee]nc(odedCommand)?\s+[A-Za-z0-9+/=]{40,}' }
  @{ K = 'blob';         W = 20; L = 'Ofuscado.Blob';
     Rx = '[A-Za-z0-9+/]{320,}={0,2}' }
  @{ K = 'persist';      W = 20; L = 'Persistência.Oculta';
     Rx = 'schtasks\s*/create|reg\s+add.{0,60}\\run\b|New-Service\s+-Name|sc(\.exe)?\s+create\s' }
  @{ K = 'hiden';        W = 8;  L = 'Janela.Oculta';
     Rx = '-WindowStyle\s+Hidden|-w\s+hidden|\bhidd(en|e)\b' }
  @{ K = 'miner';        W = 20; L = 'Minerador';
     Rx = 'stratum\+tcp|xmrig|minerd|cpuminer|nicehash|--donate-level' }
  @{ K = 'download';     W = 8;  L = 'Download.Rede';
     Rx = 'Invoke-WebRequest|DownloadString|DownloadFile|WebClient|Start-BitsTransfer|\biwr\b|\bcurl\b|\bwget\b' }
  @{ K = 'iex';          W = 12; L = 'Execução.Dinâmica';
     Rx = '\bIEX\b|Invoke-Expression' }
)

# sinais de contexto (não são conteúdo, são circunstância)
$script:YsyWeights = @{
  hash_conhecido    = 100
  extensao_dupla    = 22
  entropia_alta     = 14
  pe_sem_assinatura = 12
  processo_temp     = 16
}

$script:YsyDevDir  = '\\node_modules\\|\\\.git\\|\\venv\\|\\site-packages\\|\\__pycache__\\|\\\.vscode\\|\\\.nuget\\|\\packages\\lib\\'
$script:YsySafeDir = '^[A-Z]:\\Program Files|^[A-Z]:\\Windows\\|^[A-Z]:\\ProgramData\\Microsoft\\'

# sinais que reduzem: coisas que programas legítimos fazem o tempo todo
$script:YsyCalmRules = @(
  @{ K = 'instala';   W = 18; Rx = 'Expand-Archive|Install-Module|Install-Package|Install-Script|choco\s+install|winget\s+install|npm\s+(i|install)\b|pip\s+install|dotnet\s+add|nuget\s+install' }
  @{ K = 'devtool';   W = 12; Rx = 'Add-Type\s+-AssemblyName|Import-Module\s+PSReadLine|Set-StrictMode|#requires\s+-Version' }
  @{ K = 'doc';       W = 10; Rx = '<#[\s\S]{40,}#>|\.SYNOPSIS|\.DESCRIPTION|\.PARAMETER' }
)

# limites: até 24 é ruído. 25-44 baixo, 45-64 médio, 65-84 alto, 85+ crítico.
function Get-YsySeverity([int]$Score) {
  if ($Score -ge 85) { return 'critical' }
  if ($Score -ge 65) { return 'high' }
  if ($Score -ge 45) { return 'medium' }
  if ($Score -ge 25) { return 'low' }
  return 'safe'
}

function Get-YsyVerdict {
  param(
    [string]$Path,
    [long]$Length = 0,
    [string]$Name = '',
    [string]$Head = '',
    [double]$Entropy = 0,
    [string]$SignatureStatus = '',
    [string]$Kind = 'file'      # file | process
  )

  $score   = 0
  $reasons = New-Object System.Collections.ArrayList
  $label   = $null
  $best    = 0
  $hit     = @{}

  if (-not $Name) { try { $Name = [System.IO.Path]::GetFileName($Path) } catch { $Name = $Path } }
  $ext = ''
  try { $ext = [System.IO.Path]::GetExtension($Name).ToLower() } catch {}

  # 0. tabela de nomes e expressões: isso é um antivírus, não um vírus.
  #    nenhum malware declara quatro tabelas de regra em texto claro.
  if ($Head -and ([regex]::Matches($Head, "Rx\s*=\s*'")).Count -ge 4) {
    return @{ Score = 0; Severity = 'safe'; Label = $null; Reasons = 'tabela de regras: scanner, não ameaça' }
  }

  # 1. conteúdo (só scripts de texto, até 2MB - binário não é lido como texto)
  if ($Head) {
    foreach ($r in $script:YsyRules) {
      if ($Head -match $r.Rx) {
        $score += $r.W
        $hit[$r.K] = $true
        [void]$reasons.Add(('{0} (+{1})' -f $r.K, $r.W))
        if ($r.W -gt $best) { $best = $r.W; $label = $r.L }
      }
    }
  }

  # 1b. omissão de contexto: instalador de verdade baixa e roda o que baixou
  $installer = ($Head -match 'Expand-Archive|Install-Module|Install-Package|Install-Script|choco\s+install|winget\s+install|npm\s+(i|install)\b|pip\s+install|dotnet\s+add|nuget\s+install')

  # 1c. combinação: baixa da rede e executa o que baixou, na mesma página
  if ($hit['download'] -and ($hit['iex'] -or $hit['exec_chain'])) {
    $bonus = 30
    if ($installer -and $Head -match 'https://') { $bonus = 10 }
    $score += $bonus
    [void]$reasons.Add(('baixa e executa (+{0})' -f $bonus))
    if (-not $label) { $label = 'Trojan.Dropper' }
  }

  # 2. nome enganoso
  if ($Name -match '\.(pdf|jpg|jpeg|png|doc|docx|xls|xlsx|mp3|mp4|txt|zip|rar|7z)\.(exe|scr|bat|cmd|ps1|vbs|js|com|pif|hta)$') {
    $score += $script:YsyWeights.extensao_dupla
    [void]$reasons.Add('nome imita documento')
    if (-not $label) { $label = 'Enganação.ExtensãoDupla' }
  }

  # 3. binário empacotado
  if ($ext -match '^\.(exe|dll|scr|sys|ocx)$' -and $Entropy -ge 7.5 -and $Length -gt 8192) {
    $score += $script:YsyWeights.entropia_alta
    [void]$reasons.Add(('entropia {0}' -f $Entropy))
    if (-not $label) { $label = 'Possível.Empacotado' }
  }

  # 4. binário sem assinatura digital
  if ($ext -match '^\.(exe|dll|scr|sys|ocx)$' -and $SignatureStatus -eq 'NotSigned') {
    $score += $script:YsyWeights.pe_sem_assinatura
    [void]$reasons.Add('sem assinatura digital')
  }

  # 5. lugar de onde veio
  if ($Kind -eq 'process' -and $Path -match '\\AppData\\Local\\Temp\\|\\Downloads\\') {
    $score += $script:YsyWeights.processo_temp
    [void]$reasons.Add('rodando de pasta temporária')
  }

  # 6. o que programa honesto também faz
  if ($Head) {
    foreach ($c in $script:YsyCalmRules) {
      if ($Head -match $c.Rx) {
        $score -= $c.W
        [void]$reasons.Add(('{0} (-{1})' -f $c.K, $c.W))
      }
    }
  }

  # 7. contexto que reduz: assinatura válida, pasta de sistema, pasta de desenvolvimento
  if ($SignatureStatus -eq 'Valid') {
    $score -= 40
    [void]$reasons.Add('assinado (-40)')
  }
  if ($Path -match $script:YsySafeDir) {
    $score -= 25
    [void]$reasons.Add('pasta de sistema (-25)')
  }
  if ($Path -match $script:YsyDevDir) {
    $score -= 20
    [void]$reasons.Add('pasta de desenvolvimento (-20)')
  }

  if ($score -lt 0) { $score = 0 }

  # 8. um sinal só não passa de médio - a não ser que seja shell/ransomware
  $severity = Get-YsySeverity $score
  $hits = @($reasons | Where-Object { $_ -match '^[a-z_]+ \(\+\d+\)$' }).Count
  if ($severity -in @('high', 'critical') -and $hits -lt 2 -and $label -notin @('Backdoor.Shell', 'Ransomware')) {
    $severity = 'medium'
    [void]$reasons.Add('sinal único - rebaixado')
  }
  if ($score -lt 25) { $severity = 'safe' }
  if (-not $label -and $severity -ne 'safe') { $label = 'Suspeito' }

  return @{
    Score    = [int]$score
    Severity = $severity
    Label    = $label
    Reasons  = ($reasons -join ' · ')
  }
}
