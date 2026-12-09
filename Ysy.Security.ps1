# =========================================================
#  Ysy.security - minimal endpoint guard
#  WPF + PowerShell 5.1 · UI minimalista, preto e branco
#  v1.5 · watcher nativo · autoproteção · persistência · menu de contexto
#  · motor de veredito por pontuação (Ysy.Detect.ps1) · launcher sem console
# =========================================================
$script:BootClock = [System.Diagnostics.Stopwatch]::StartNew()

# --- esconde a janela de console antes de qualquer coisa ----------------
# Só ShowWindow: FreeConsole derruba o host do PowerShell com "identificador
# inválido" na primeira escrita. O launcher .vbs já roda sem console nenhum.
try {
  Add-Type -Name Win -Namespace Native -MemberDefinition @'
[DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
[DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
'@
  $h = [Native.Win]::GetConsoleWindow()
  if ($h -ne [IntPtr]::Zero) { [void][Native.Win]::ShowWindow($h, 0) }
} catch {}

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml

$ErrorActionPreference = 'Stop'
$script:AppRoot        = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:QuarantineDir  = Join-Path $AppRoot 'quarantine'
$script:LogDir         = Join-Path $AppRoot 'logs'
$script:LogFile        = Join-Path $LogDir 'ysy.log'
foreach ($d in @($QuarantineDir, $LogDir)) { if (-not (Test-Path $d)) { New-Item -ItemType Directory -Force $d | Out-Null } }

# qualquer erro fatal vai para o disco em vez de sumir na janela oculta
trap {
  $line = '{0}  ERRO FATAL: {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $_.Exception.Message
  try { Add-Content -LiteralPath (Join-Path $script:AppRoot 'err.log') -Value $line -Encoding UTF8 } catch {}
  try { Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 } catch {}
  break
}

# config do app (pastas extras, partículas)
$script:ConfigPath = Join-Path $AppRoot 'config.json'
if (Test-Path $script:ConfigPath) { $script:Config = Get-Content $script:ConfigPath -Raw | ConvertFrom-Json } else { $script:Config = [pscustomobject]@{ extra_folders = @(); particles = $true } }
if (-not $script:Config.PSObject.Properties['extra_folders']) { $script:Config | Add-Member -NotePropertyName extra_folders -NotePropertyValue @() -Force }
if (-not $script:Config.PSObject.Properties['particles']) { $script:Config | Add-Member -NotePropertyName particles -NotePropertyValue $true -Force }
if (-not $script:Config.PSObject.Properties['quarantine_password_sha256']) { $script:Config | Add-Member -NotePropertyName quarantine_password_sha256 -NotePropertyValue '' -Force }
if (-not $script:Config.PSObject.Properties['protect_running']) { $script:Config | Add-Member -NotePropertyName protect_running -NotePropertyValue $true -Force }
if (-not $script:Config.extra_folders) { $script:Config.extra_folders = @() }
function Save-Config { $script:Config | ConvertTo-Json -Depth 5 | Set-Content -Encoding UTF8 $script:ConfigPath }

$script:UiQueue   = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'
$script:ScanPS    = $null
$script:ScanShared = $null
$script:RTPS      = $null
$script:RTShared  = $null
$script:FilesScanned = 0
$script:Threats      = 0
$script:QuarantineIndex = @()

function Write-YsyLog([string]$text) {
  $line = '{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $text
  Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8
  $script:UiQueue.Enqueue(@{ Kind = 'Log'; Text = $line })
}

# ------------------------------------------------------------------ proteção
# pasta de estado fora do app: o watchdog e o "parar de propósito" ficam aqui
# para que matar o Ysy não apague a própria testemunha.
$script:StateDir     = Join-Path $env:LOCALAPPDATA 'Ysy'
if (-not (Test-Path $script:StateDir)) { New-Item -ItemType Directory -Force $script:StateDir | Out-Null }
$script:GuardPidFile = Join-Path $script:StateDir 'guard.pid'
$script:WatchPidFile = Join-Path $script:StateDir 'watchdog.pid'
$script:WatchStop    = Join-Path $script:StateDir 'watchdog.stop'

function Install-YsyContextMenu {
  try {
    # via API do Registro: o provider do PowerShell trata o "*" do caminho como curinga
    $scan = Join-Path $script:AppRoot 'Ysy.Scan.ps1'
    $cmd  = 'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Path "%1"' -f $scan
    $icon = Join-Path $script:AppRoot 'ysy.ico'
    foreach ($rel in @('Software\Classes\*\shell\YsyScan', 'Software\Classes\Directory\shell\YsyScan')) {
      $k = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($rel)
      if (-not $k) { continue }
      $k.SetValue('', 'Escanear com Ysy')
      $k.SetValue('Icon', $icon)
      $c = $k.CreateSubKey('command')
      if ($c) { $c.SetValue('', $cmd); $c.Close() }
      $k.Close()
    }
    Write-YsyLog 'menu de contexto instalado (Escanear com Ysy)'
  } catch { Write-YsyLog ('menu de contexto: ' + $_.Exception.Message) }
}

function Start-YsyWatchdog {
  try {
    Set-Content -Encoding ASCII $script:GuardPidFile ([string]$PID)
    $running = $false
    if (Test-Path $script:WatchPidFile) {
      $old = 0
      try { $old = [int]((Get-Content $script:WatchPidFile -Raw).Trim()) } catch {}
      if ($old -gt 0 -and (Get-Process -Id $old -ErrorAction SilentlyContinue)) { $running = $true }
    }
    if ($running) { return }
    Remove-Item $script:WatchStop -Force -ErrorAction SilentlyContinue
    $wd = Join-Path $script:AppRoot 'Ysy.Watchdog.ps1'
    if (-not (Test-Path $wd)) { return }
    $launcher = Join-Path $script:AppRoot 'Iniciar Ysy.security.vbs'
    $wdArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden',
                '-File', ('"{0}"' -f $wd), '-Launcher', ('"{0}"' -f $launcher))
    $p = Start-Process powershell.exe -ArgumentList $wdArgs -WindowStyle Hidden -PassThru
    Set-Content -Encoding ASCII $script:WatchPidFile ([string]$p.Id)
    Write-YsyLog ('autoproteção ativa (watchdog ' + $p.Id + ')')
  } catch { Write-YsyLog ('watchdog: ' + $_.Exception.Message) }
}

function Stop-YsyWatchdog {
  try { New-Item -ItemType File -Force $script:WatchStop | Out-Null } catch {}
  try {
    if (Test-Path $script:WatchPidFile) {
      $w = [int]((Get-Content $script:WatchPidFile -Raw).Trim())
      Stop-Process -Id $w -Force -ErrorAction SilentlyContinue
    }
  } catch {}
}

function Update-YsySignatures {
  try {
    $sigPath = Join-Path $script:AppRoot 'signatures.json'
    $drop    = Join-Path $script:AppRoot 'signatures.d'
    if (-not (Test-Path $drop)) { New-Item -ItemType Directory -Force $drop | Out-Null }
    $sig = Get-Content $sigPath -Raw | ConvertFrom-Json
    $known = @{}
    foreach ($p in $sig.known_hashes.PSObject.Properties) { $known[$p.Name.ToLower()] = $p.Value }
    $added = 0

    # listas locais: signatures.d\*.json
    foreach ($f in @(Get-ChildItem $drop -Filter '*.json' -ErrorAction SilentlyContinue)) {
      try {
        $extra = Get-Content $f.FullName -Raw | ConvertFrom-Json
        foreach ($p in $extra.PSObject.Properties) {
          $k = $p.Name.ToLower()
          if (-not $known.ContainsKey($k)) { $known[$k] = [string]$p.Value; $added++ }
        }
      } catch { Write-YsyLog ('lista de assinaturas inválida: ' + $f.Name) }
    }

    # lista remota: baixa no máximo uma vez por dia e fica em cache
    $urls = @()
    try { if ($sig.signature_urls) { $urls = @($sig.signature_urls) } } catch {}
    $cachePath = Join-Path $script:StateDir 'sig-remote.json'
    $cacheAge = 99
    if (Test-Path $cachePath) { $cacheAge = ((Get-Date) - (Get-Item $cachePath).LastWriteTime).TotalHours }
    if ($urls.Count -gt 0 -and $cacheAge -ge 24) {
      [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
      $remote = @{}
      foreach ($u in $urls) {
        try {
          $txt = (Invoke-WebRequest -Uri $u -UseBasicParsing -TimeoutSec 15).Content
          $j = $txt | ConvertFrom-Json
          foreach ($p in $j.PSObject.Properties) { $remote[$p.Name.ToLower()] = [string]$p.Value }
        } catch { Write-YsyLog ('assinaturas: falha ao baixar ' + $u) }
      }
      if ($remote.Count -gt 0) { $remote | ConvertTo-Json | Set-Content -Encoding UTF8 $cachePath }
    }
    if (Test-Path $cachePath) {
      try {
        $j = Get-Content $cachePath -Raw | ConvertFrom-Json
        foreach ($p in $j.PSObject.Properties) {
          $k = $p.Name.ToLower()
          if (-not $known.ContainsKey($k)) { $known[$k] = [string]$p.Value; $added++ }
        }
      } catch {}
    }

    if ($added -gt 0) {
      $ordered = [ordered]@{}
      foreach ($k in ($known.Keys | Sort-Object)) { $ordered[$k] = $known[$k] }
      $sig.known_hashes = [pscustomobject]$ordered
      $sig | ConvertTo-Json -Depth 6 | Set-Content -Encoding UTF8 $sigPath
      Write-YsyLog ("assinaturas atualizadas: +$added hashes")
    }
  } catch { Write-YsyLog ('assinaturas: ' + $_.Exception.Message) }
}

function Register-YsySecurityCenter {
  # o Centro de Segurança só aceita produto registrado por serviço assinado.
  # tentativa best-effort; se negar, fica no log e o Ysy segue funcionando.
  try {
    $existing = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop)
    if ($existing | Where-Object { $_.displayName -match 'Ysy' }) { return }
    $null = New-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -Property @{
      displayName = 'Ysy.security'
      productState = 0x60110
      pathToSignedProductExe = (Join-Path $script:AppRoot 'Ysy.Security.ps1')
      timestamp = [string](Get-Date -Format 's')
    } -ErrorAction Stop
    Write-YsyLog 'registrado no Centro de Segurança do Windows'
  } catch { Write-YsyLog 'Centro de Segurança: registro negado (exige produto assinado)' }
}

function Confirm-QuarantineAction {
  $expected = [string]$script:Config.quarantine_password_sha256
  if (-not $expected) { return $true }
  try {
    Add-Type -AssemblyName Microsoft.VisualBasic
    $pwd = [Microsoft.VisualBasic.Interaction]::InputBox('Senha da quarentena:', 'Ysy.security', '')
    if (-not $pwd) { return $false }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $digest = -join ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($pwd)) | ForEach-Object { $_.ToString('x2') })
    return ($digest -eq $expected.ToLower())
  } catch { return $false }
}

# ------------------------------------------------------------------ XAML
[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Ysy.security" Width="1060" Height="680"
        WindowStyle="None" AllowsTransparency="True" Background="Transparent"
        ResizeMode="NoResize" WindowStartupLocation="CenterScreen"
        FontFamily="Segoe UI Variable Display, Segoe UI" FontSize="12"
        UseLayoutRounding="True">
  <Window.Resources>
    <Style x:Key="WinBtn" TargetType="Button">
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="Foreground" Value="#6E6E6E"/>
      <Setter Property="Width" Value="30"/>
      <Setter Property="Height" Value="26"/>
      <Setter Property="FontSize" Value="11"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="b" Background="{TemplateBinding Background}" CornerRadius="13">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="b" Property="Background" Value="#FFFFFF"/>
                <Setter Property="Foreground" Value="#000000"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="Nav" TargetType="Button">
      <Setter Property="Foreground" Value="#7A7A7A"/>
      <Setter Property="Height" Value="40"/>
      <Setter Property="Margin" Value="0,0,0,4"/>
      <Setter Property="FontSize" Value="13"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Grid Background="Transparent">
              <Border x:Name="hb" Background="#101010" CornerRadius="10" Margin="0,2" Opacity="0"/>
              <ContentPresenter x:Name="c" Margin="16,0,0,0" VerticalAlignment="Center">
                <ContentPresenter.RenderTransform><TranslateTransform/></ContentPresenter.RenderTransform>
              </ContentPresenter>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter Property="Foreground" Value="#FFFFFF"/>
                <Trigger.EnterActions><BeginStoryboard><Storyboard>
                  <DoubleAnimation Storyboard.TargetName="hb" Storyboard.TargetProperty="Opacity" To="1" Duration="0:0:0.18"/>
                  <DoubleAnimation Storyboard.TargetName="c" Storyboard.TargetProperty="(UIElement.RenderTransform).(TranslateTransform.X)" To="5" Duration="0:0:0.22">
                    <DoubleAnimation.EasingFunction><QuinticEase EasingMode="EaseOut"/></DoubleAnimation.EasingFunction>
                  </DoubleAnimation>
                </Storyboard></BeginStoryboard></Trigger.EnterActions>
                <Trigger.ExitActions><BeginStoryboard><Storyboard>
                  <DoubleAnimation Storyboard.TargetName="hb" Storyboard.TargetProperty="Opacity" To="0" Duration="0:0:0.25"/>
                  <DoubleAnimation Storyboard.TargetName="c" Storyboard.TargetProperty="(UIElement.RenderTransform).(TranslateTransform.X)" To="0" Duration="0:0:0.28">
                    <DoubleAnimation.EasingFunction><QuinticEase EasingMode="EaseOut"/></DoubleAnimation.EasingFunction>
                  </DoubleAnimation>
                </Storyboard></BeginStoryboard></Trigger.ExitActions>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="Primary" TargetType="Button">
      <Setter Property="Foreground" Value="#000000"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FontSize" Value="12"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Grid x:Name="g" RenderTransformOrigin="0.5,0.5">
              <Grid.RenderTransform><ScaleTransform/></Grid.RenderTransform>
              <Border Background="#FFFFFF" BorderBrush="#FFFFFF" BorderThickness="1" CornerRadius="19"/>
              <Border x:Name="hv" Background="#D4D4D4" CornerRadius="19" Opacity="0"/>
              <ContentPresenter Margin="22,11" HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Trigger.EnterActions><BeginStoryboard><Storyboard>
                  <DoubleAnimation Storyboard.TargetName="hv" Storyboard.TargetProperty="Opacity" To="1" Duration="0:0:0.18"/>
                  <DoubleAnimation Storyboard.TargetName="g" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleX)" To="1.025" Duration="0:0:0.2">
                    <DoubleAnimation.EasingFunction><CubicEase EasingMode="EaseOut"/></DoubleAnimation.EasingFunction>
                  </DoubleAnimation>
                  <DoubleAnimation Storyboard.TargetName="g" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleY)" To="1.025" Duration="0:0:0.2">
                    <DoubleAnimation.EasingFunction><CubicEase EasingMode="EaseOut"/></DoubleAnimation.EasingFunction>
                  </DoubleAnimation>
                </Storyboard></BeginStoryboard></Trigger.EnterActions>
                <Trigger.ExitActions><BeginStoryboard><Storyboard>
                  <DoubleAnimation Storyboard.TargetName="hv" Storyboard.TargetProperty="Opacity" To="0" Duration="0:0:0.25"/>
                  <DoubleAnimation Storyboard.TargetName="g" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleX)" To="1" Duration="0:0:0.25"/>
                  <DoubleAnimation Storyboard.TargetName="g" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleY)" To="1" Duration="0:0:0.25"/>
                </Storyboard></BeginStoryboard></Trigger.ExitActions>
              </Trigger>
              <Trigger Property="IsPressed" Value="True">
                <Setter TargetName="g" Property="Opacity" Value="0.7"/>
                <Setter TargetName="g" Property="Margin" Value="2,1"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False">
                <Setter Property="Opacity" Value="0.35"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="Ghost" TargetType="Button">
      <Setter Property="Foreground" Value="#FFFFFF"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FontSize" Value="12"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Grid x:Name="g" RenderTransformOrigin="0.5,0.5">
              <Grid.RenderTransform><ScaleTransform/></Grid.RenderTransform>
              <Border Background="Transparent" BorderBrush="#333333" BorderThickness="1" CornerRadius="19"/>
              <Border x:Name="hv" Background="#1F1F1F" CornerRadius="19" Opacity="0"/>
              <ContentPresenter Margin="22,11" HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Trigger.EnterActions><BeginStoryboard><Storyboard>
                  <DoubleAnimation Storyboard.TargetName="hv" Storyboard.TargetProperty="Opacity" To="1" Duration="0:0:0.18"/>
                  <DoubleAnimation Storyboard.TargetName="g" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleX)" To="1.025" Duration="0:0:0.2">
                    <DoubleAnimation.EasingFunction><CubicEase EasingMode="EaseOut"/></DoubleAnimation.EasingFunction>
                  </DoubleAnimation>
                  <DoubleAnimation Storyboard.TargetName="g" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleY)" To="1.025" Duration="0:0:0.2">
                    <DoubleAnimation.EasingFunction><CubicEase EasingMode="EaseOut"/></DoubleAnimation.EasingFunction>
                  </DoubleAnimation>
                </Storyboard></BeginStoryboard></Trigger.EnterActions>
                <Trigger.ExitActions><BeginStoryboard><Storyboard>
                  <DoubleAnimation Storyboard.TargetName="hv" Storyboard.TargetProperty="Opacity" To="0" Duration="0:0:0.25"/>
                  <DoubleAnimation Storyboard.TargetName="g" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleX)" To="1" Duration="0:0:0.25"/>
                  <DoubleAnimation Storyboard.TargetName="g" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleY)" To="1" Duration="0:0:0.25"/>
                </Storyboard></BeginStoryboard></Trigger.ExitActions>
              </Trigger>
              <Trigger Property="IsPressed" Value="True">
                <Setter TargetName="g" Property="Opacity" Value="0.7"/>
                <Setter TargetName="g" Property="Margin" Value="2,1"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False">
                <Setter Property="Opacity" Value="0.35"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="Switch" TargetType="CheckBox">
      <Setter Property="Foreground" Value="#9A9A9A"/>
      <Setter Property="Margin" Value="0,5"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="CheckBox">
            <Grid Width="300" Background="Transparent">
              <ContentPresenter VerticalAlignment="Center" HorizontalAlignment="Left"/>
              <Grid Width="36" Height="20" HorizontalAlignment="Right">
                <Border CornerRadius="10" Background="#1C1C1C" BorderBrush="#383838" BorderThickness="1"/>
                <Border x:Name="on" CornerRadius="10" Background="#FFFFFF" Opacity="0"/>
                <Grid Width="14" Height="14" HorizontalAlignment="Left" Margin="3,0,0,0">
                  <Grid.RenderTransform><TranslateTransform x:Name="move"/></Grid.RenderTransform>
                  <Ellipse Fill="#8A8A8A"/>
                  <Ellipse x:Name="dark" Fill="#000000" Opacity="0"/>
                </Grid>
              </Grid>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsChecked" Value="True">
                <Trigger.EnterActions><BeginStoryboard><Storyboard>
                  <DoubleAnimation Storyboard.TargetName="move" Storyboard.TargetProperty="X" To="16" Duration="0:0:0.2"/>
                  <DoubleAnimation Storyboard.TargetName="on" Storyboard.TargetProperty="Opacity" To="1" Duration="0:0:0.2"/>
                  <DoubleAnimation Storyboard.TargetName="dark" Storyboard.TargetProperty="Opacity" To="1" Duration="0:0:0.2"/>
                </Storyboard></BeginStoryboard></Trigger.EnterActions>
                <Trigger.ExitActions><BeginStoryboard><Storyboard>
                  <DoubleAnimation Storyboard.TargetName="move" Storyboard.TargetProperty="X" To="0" Duration="0:0:0.2"/>
                  <DoubleAnimation Storyboard.TargetName="on" Storyboard.TargetProperty="Opacity" To="0" Duration="0:0:0.2"/>
                  <DoubleAnimation Storyboard.TargetName="dark" Storyboard.TargetProperty="Opacity" To="0" Duration="0:0:0.2"/>
                </Storyboard></BeginStoryboard></Trigger.ExitActions>
              </Trigger>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter Property="Foreground" Value="#FFFFFF"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style TargetType="ListBoxItem">
      <Setter Property="Foreground" Value="#BDBDBD"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ListBoxItem">
            <Border x:Name="b" CornerRadius="8" Padding="12,9" Margin="0,1" Background="Transparent">
              <ContentPresenter/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True">
                <Setter TargetName="b" Property="Background" Value="#161616"/>
              </Trigger>
              <Trigger Property="IsSelected" Value="True">
                <Setter TargetName="b" Property="Background" Value="#FFFFFF"/>
                <Setter Property="Foreground" Value="#000000"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <Style x:Key="Card" TargetType="Border">
      <Setter Property="Background" Value="#0C0C0C"/>
      <Setter Property="BorderBrush" Value="#1F1F1F"/>
      <Setter Property="BorderThickness" Value="1"/>
      <Setter Property="CornerRadius" Value="14"/>
      <Setter Property="Padding" Value="20,14"/>
      <Setter Property="Margin" Value="5,0"/>
      <Style.Triggers>
        <Trigger Property="IsMouseOver" Value="True">
          <Setter Property="BorderBrush" Value="#8A8A8A"/>
          <Setter Property="Background" Value="#121212"/>
        </Trigger>
      </Style.Triggers>
    </Style>
  </Window.Resources>

  <Window.Triggers>
    <!-- o storyboard de carga antigo foi desligado (evento que nunca dispara
         nesta janela). O splash e a entrada do painel agora são dirigidos por
         Start-Boot / End-Splash, no script, para poder ter etapas e texto. -->
    <EventTrigger RoutedEvent="FrameworkElement.ToolTipOpening">
      <BeginStoryboard><Storyboard>
        <!-- splash: escudo se desenha, nome sobe, linha cresce, tela dissolve -->
        <DoubleAnimation Storyboard.TargetName="SplashImage" Storyboard.TargetProperty="Opacity" From="0" To="1" Duration="0:0:0.5"/>
        <DoubleAnimation Storyboard.TargetName="SplashImage" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleX)" From="0.4" To="1" Duration="0:0:0.9">
          <DoubleAnimation.EasingFunction><BackEase EasingMode="EaseOut" Amplitude="0.6"/></DoubleAnimation.EasingFunction>
        </DoubleAnimation>
        <DoubleAnimation Storyboard.TargetName="SplashImage" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleY)" From="0.4" To="1" Duration="0:0:0.9">
          <DoubleAnimation.EasingFunction><BackEase EasingMode="EaseOut" Amplitude="0.6"/></DoubleAnimation.EasingFunction>
        </DoubleAnimation>
        <DoubleAnimation Storyboard.TargetName="SplashLogo" Storyboard.TargetProperty="Opacity" From="0" To="1" BeginTime="0:0:0.6" Duration="0:0:0.6"/>
        <DoubleAnimation Storyboard.TargetName="SplashLogo" Storyboard.TargetProperty="(UIElement.RenderTransform).(TranslateTransform.Y)" From="18" To="0" BeginTime="0:0:0.6" Duration="0:0:0.7">
          <DoubleAnimation.EasingFunction><CubicEase EasingMode="EaseOut"/></DoubleAnimation.EasingFunction>
        </DoubleAnimation>
        <DoubleAnimation Storyboard.TargetName="SplashSub" Storyboard.TargetProperty="Opacity" From="0" To="1" BeginTime="0:0:0.8" Duration="0:0:0.6"/>
        <DoubleAnimation Storyboard.TargetName="SplashSub" Storyboard.TargetProperty="(UIElement.RenderTransform).(TranslateTransform.Y)" From="12" To="0" BeginTime="0:0:0.8" Duration="0:0:0.7">
          <DoubleAnimation.EasingFunction><CubicEase EasingMode="EaseOut"/></DoubleAnimation.EasingFunction>
        </DoubleAnimation>
        <DoubleAnimation Storyboard.TargetName="SplashLine" Storyboard.TargetProperty="Width" From="0" To="160" BeginTime="0:0:0.8" Duration="0:0:1">
          <DoubleAnimation.EasingFunction><CubicEase EasingMode="EaseInOut"/></DoubleAnimation.EasingFunction>
        </DoubleAnimation>
        <DoubleAnimation Storyboard.TargetName="Splash" Storyboard.TargetProperty="Opacity" From="1" To="0" BeginTime="0:0:2.1" Duration="0:0:0.45"/>
        <ObjectAnimationUsingKeyFrames Storyboard.TargetName="Splash" Storyboard.TargetProperty="Visibility">
          <DiscreteObjectKeyFrame KeyTime="0:0:2.55" Value="{x:Static Visibility.Collapsed}"/>
        </ObjectAnimationUsingKeyFrames>
        <!-- entrada do painel -->
        <DoubleAnimation Storyboard.TargetName="Side" Storyboard.TargetProperty="Opacity" From="0" To="1" BeginTime="0:0:2.15" Duration="0:0:0.6"/>
        <DoubleAnimation Storyboard.TargetName="Side" Storyboard.TargetProperty="(UIElement.RenderTransform).(TranslateTransform.Y)" From="18" To="0" BeginTime="0:0:2.15" Duration="0:0:0.7">
          <DoubleAnimation.EasingFunction><CubicEase EasingMode="EaseOut"/></DoubleAnimation.EasingFunction>
        </DoubleAnimation>
        <DoubleAnimation Storyboard.TargetName="Hero" Storyboard.TargetProperty="Opacity" From="0" To="1" BeginTime="0:0:2.25" Duration="0:0:0.6"/>
        <DoubleAnimation Storyboard.TargetName="Hero" Storyboard.TargetProperty="(UIElement.RenderTransform).(TranslateTransform.Y)" From="18" To="0" BeginTime="0:0:2.25" Duration="0:0:0.7">
          <DoubleAnimation.EasingFunction><CubicEase EasingMode="EaseOut"/></DoubleAnimation.EasingFunction>
        </DoubleAnimation>
        <DoubleAnimation Storyboard.TargetName="Card1" Storyboard.TargetProperty="Opacity" From="0" To="1" BeginTime="0:0:2.40" Duration="0:0:0.6"/>
        <DoubleAnimation Storyboard.TargetName="Card1" Storyboard.TargetProperty="(UIElement.RenderTransform).(TranslateTransform.Y)" From="18" To="0" BeginTime="0:0:2.40" Duration="0:0:0.7">
          <DoubleAnimation.EasingFunction><CubicEase EasingMode="EaseOut"/></DoubleAnimation.EasingFunction>
        </DoubleAnimation>
        <DoubleAnimation Storyboard.TargetName="Card2" Storyboard.TargetProperty="Opacity" From="0" To="1" BeginTime="0:0:2.50" Duration="0:0:0.6"/>
        <DoubleAnimation Storyboard.TargetName="Card2" Storyboard.TargetProperty="(UIElement.RenderTransform).(TranslateTransform.Y)" From="18" To="0" BeginTime="0:0:2.50" Duration="0:0:0.7">
          <DoubleAnimation.EasingFunction><CubicEase EasingMode="EaseOut"/></DoubleAnimation.EasingFunction>
        </DoubleAnimation>
        <DoubleAnimation Storyboard.TargetName="Card3" Storyboard.TargetProperty="Opacity" From="0" To="1" BeginTime="0:0:2.60" Duration="0:0:0.6"/>
        <DoubleAnimation Storyboard.TargetName="Card3" Storyboard.TargetProperty="(UIElement.RenderTransform).(TranslateTransform.Y)" From="18" To="0" BeginTime="0:0:2.60" Duration="0:0:0.7">
          <DoubleAnimation.EasingFunction><CubicEase EasingMode="EaseOut"/></DoubleAnimation.EasingFunction>
        </DoubleAnimation>
      </Storyboard></BeginStoryboard>
      <BeginStoryboard><Storyboard BeginTime="0:0:0" RepeatBehavior="Forever">
        <DoubleAnimation Storyboard.TargetName="Wave1" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleX)" From="1" To="1.5" Duration="0:0:3"/>
        <DoubleAnimation Storyboard.TargetName="Wave1" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleY)" From="1" To="1.5" Duration="0:0:3"/>
        <DoubleAnimation Storyboard.TargetName="Wave1" Storyboard.TargetProperty="Opacity" From="0.35" To="0" Duration="0:0:3"/>
      </Storyboard></BeginStoryboard>
      <BeginStoryboard><Storyboard BeginTime="0:0:1.5" RepeatBehavior="Forever">
        <DoubleAnimation Storyboard.TargetName="Wave2" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleX)" From="1" To="1.5" Duration="0:0:3"/>
        <DoubleAnimation Storyboard.TargetName="Wave2" Storyboard.TargetProperty="(UIElement.RenderTransform).(ScaleTransform.ScaleY)" From="1" To="1.5" Duration="0:0:3"/>
        <DoubleAnimation Storyboard.TargetName="Wave2" Storyboard.TargetProperty="Opacity" From="0.35" To="0" Duration="0:0:3"/>
      </Storyboard></BeginStoryboard>
    </EventTrigger>
  </Window.Triggers>

  <Border x:Name="Root" CornerRadius="20" Background="#050505" BorderBrush="#242424" BorderThickness="1">
    <Grid>
      <Grid.ColumnDefinitions>
        <ColumnDefinition Width="220"/>
        <ColumnDefinition Width="*"/>
      </Grid.ColumnDefinitions>

      <Canvas x:Name="Fx" Grid.ColumnSpan="2" Margin="14" ClipToBounds="True" IsHitTestVisible="False">
        <Ellipse x:Name="Spot" Width="420" Height="420" Canvas.Left="-500" Canvas.Top="-500">
          <Ellipse.Fill>
            <RadialGradientBrush>
              <GradientStop Color="#14FFFFFF" Offset="0"/>
              <GradientStop Color="#00FFFFFF" Offset="1"/>
            </RadialGradientBrush>
          </Ellipse.Fill>
        </Ellipse>
      </Canvas>

      <Border Grid.Column="0" BorderBrush="#181818" BorderThickness="0,0,1,0">
        <Border.Background>
          <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
            <GradientStop Color="#070707" Offset="0"/>
            <GradientStop Color="#000000" Offset="1"/>
          </LinearGradientBrush>
        </Border.Background>
      </Border>

      <Grid x:Name="Side" Grid.Column="0" Margin="18,30,18,22" Opacity="0">
        <Grid.RenderTransform><TranslateTransform/></Grid.RenderTransform>
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/>
          <RowDefinition Height="*"/>
          <RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>
        <StackPanel>
          <StackPanel Orientation="Horizontal" Margin="8,0,0,34">
            <Image x:Name="SideLogo" Width="34" Height="34" RenderOptions.BitmapScalingMode="HighQuality">
              <Image.Effect><DropShadowEffect Color="#FFFFFF" BlurRadius="14" ShadowDepth="0" Opacity="0.18"/></Image.Effect>
            </Image>
            <StackPanel Margin="10,0,0,0" VerticalAlignment="Center">
              <TextBlock FontSize="17" FontWeight="Bold">
                <Run Text="Ysy" Foreground="#FFFFFF"/><Run Text=".security" Foreground="#6E6E6E"/>
              </TextBlock>
              <TextBlock Text="endpoint guard" FontSize="9" Foreground="#3A3A3A" Margin="0,1,0,0"/>
            </StackPanel>
          </StackPanel>
          <Grid>
            <Border x:Name="NavIndicator" Height="40" VerticalAlignment="Top" CornerRadius="10" Background="#141414">
              <Border.RenderTransform><TranslateTransform/></Border.RenderTransform>
              <Border.Effect><DropShadowEffect Color="#FFFFFF" BlurRadius="16" ShadowDepth="0" Opacity="0.07"/></Border.Effect>
              <Rectangle Width="3" Height="16" RadiusX="1.5" RadiusY="1.5" HorizontalAlignment="Left">
                <Rectangle.Fill>
                  <LinearGradientBrush StartPoint="0,0" EndPoint="0,1">
                    <GradientStop Color="#FFFFFF" Offset="0"/>
                    <GradientStop Color="#8A8A8A" Offset="1"/>
                  </LinearGradientBrush>
                </Rectangle.Fill>
              </Rectangle>
            </Border>
            <StackPanel>
              <Button x:Name="NavHome" Style="{StaticResource Nav}" Foreground="#FFFFFF">
                <StackPanel Orientation="Horizontal">
                  <TextBlock FontFamily="Segoe MDL2 Assets" Text="&#xE80F;" FontSize="13" VerticalAlignment="Center"/>
                  <TextBlock Text="Painel" Margin="12,0,0,0" VerticalAlignment="Center"/>
                </StackPanel>
              </Button>
              <Button x:Name="NavProcesses" Style="{StaticResource Nav}">
                <StackPanel Orientation="Horizontal">
                  <TextBlock FontFamily="Segoe MDL2 Assets" Text="&#xE9D9;" FontSize="13" VerticalAlignment="Center"/>
                  <TextBlock Text="Processos" Margin="12,0,0,0" VerticalAlignment="Center"/>
                </StackPanel>
              </Button>
              <Button x:Name="NavStartup" Style="{StaticResource Nav}">
                <StackPanel Orientation="Horizontal">
                  <TextBlock FontFamily="Segoe MDL2 Assets" Text="&#xE768;" FontSize="13" VerticalAlignment="Center"/>
                  <TextBlock Text="Inicialização" Margin="12,0,0,0" VerticalAlignment="Center"/>
                </StackPanel>
              </Button>
              <Button x:Name="NavNetwork" Style="{StaticResource Nav}">
                <StackPanel Orientation="Horizontal">
                  <TextBlock FontFamily="Segoe MDL2 Assets" Text="&#xE774;" FontSize="13" VerticalAlignment="Center"/>
                  <TextBlock Text="Rede" Margin="12,0,0,0" VerticalAlignment="Center"/>
                </StackPanel>
              </Button>
              <Button x:Name="NavCleanup" Style="{StaticResource Nav}">
                <StackPanel Orientation="Horizontal">
                  <TextBlock FontFamily="Segoe MDL2 Assets" Text="&#xE74D;" FontSize="13" VerticalAlignment="Center"/>
                  <TextBlock Text="Limpeza" Margin="12,0,0,0" VerticalAlignment="Center"/>
                </StackPanel>
              </Button>
              <Button x:Name="NavSystem" Style="{StaticResource Nav}">
                <StackPanel Orientation="Horizontal">
                  <TextBlock FontFamily="Segoe MDL2 Assets" Text="&#xE770;" FontSize="13" VerticalAlignment="Center"/>
                  <TextBlock Text="Sistema" Margin="12,0,0,0" VerticalAlignment="Center"/>
                </StackPanel>
              </Button>
              <Button x:Name="NavSettings" Style="{StaticResource Nav}">
                <StackPanel Orientation="Horizontal">
                  <TextBlock FontFamily="Segoe MDL2 Assets" Text="&#xE713;" FontSize="13" VerticalAlignment="Center"/>
                  <TextBlock Text="Ajustes" Margin="12,0,0,0" VerticalAlignment="Center"/>
                </StackPanel>
              </Button>
              <Button x:Name="NavQuarantine" Style="{StaticResource Nav}">
                <StackPanel Orientation="Horizontal">
                  <TextBlock FontFamily="Segoe MDL2 Assets" Text="&#xE72E;" FontSize="13" VerticalAlignment="Center"/>
                  <TextBlock Text="Quarentena" Margin="12,0,0,0" VerticalAlignment="Center"/>
                </StackPanel>
              </Button>
              <Button x:Name="NavLogs" Style="{StaticResource Nav}">
                <StackPanel Orientation="Horizontal">
                  <TextBlock FontFamily="Segoe MDL2 Assets" Text="&#xE81C;" FontSize="13" VerticalAlignment="Center"/>
                  <TextBlock Text="Histórico" Margin="12,0,0,0" VerticalAlignment="Center"/>
                </StackPanel>
              </Button>
            </StackPanel>
          </Grid>
        </StackPanel>
        <StackPanel Grid.Row="2" Margin="16,0,0,0">
          <TextBlock x:Name="DefenderText" Text="defender: ..." FontSize="10" Foreground="#6E6E6E" TextWrapping="Wrap"/>
          <TextBlock Text="v1.5" FontSize="10" Foreground="#444444" Margin="0,6,0,0"/>
        </StackPanel>
      </Grid>

      <Grid Grid.Column="1" Margin="30,52,30,24">

        <Grid x:Name="PageHome">
          <Grid.RenderTransform><TranslateTransform/></Grid.RenderTransform>
          <Grid.RowDefinitions>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>

          <StackPanel x:Name="Hero" VerticalAlignment="Center" HorizontalAlignment="Center" Opacity="0">
            <StackPanel.RenderTransform><TranslateTransform/></StackPanel.RenderTransform>
            <Grid x:Name="OrbZone" Width="200" Height="200" Cursor="Hand" Background="Transparent">
              <Ellipse x:Name="Wave1" Width="132" Height="132" Stroke="#FFFFFF" StrokeThickness="1" Opacity="0" RenderTransformOrigin="0.5,0.5">
                <Ellipse.RenderTransform><ScaleTransform/></Ellipse.RenderTransform>
              </Ellipse>
              <Ellipse x:Name="Wave2" Width="132" Height="132" Stroke="#FFFFFF" StrokeThickness="1" Opacity="0" RenderTransformOrigin="0.5,0.5">
                <Ellipse.RenderTransform><ScaleTransform/></Ellipse.RenderTransform>
              </Ellipse>
              <Ellipse Width="174" Height="174" Stroke="#555555" StrokeThickness="1" StrokeDashArray="2 10" RenderTransformOrigin="0.5,0.5">
                <Ellipse.RenderTransform><RotateTransform x:Name="Orbit1"/></Ellipse.RenderTransform>
                <Ellipse.Triggers>
                <EventTrigger RoutedEvent="FrameworkElement.Loaded"><BeginStoryboard><Storyboard RepeatBehavior="Forever">
                  <DoubleAnimation Storyboard.TargetName="Orbit1" Storyboard.TargetProperty="Angle" From="0" To="360" Duration="0:0:30"/>
                </Storyboard></BeginStoryboard></EventTrigger>
                </Ellipse.Triggers>
              </Ellipse>
              <Ellipse Width="194" Height="194" Stroke="#3A3A3A" StrokeThickness="1" StrokeDashArray="90 40 20 40" RenderTransformOrigin="0.5,0.5">
                <Ellipse.RenderTransform><RotateTransform x:Name="Orbit2"/></Ellipse.RenderTransform>
                <Ellipse.Triggers>
                <EventTrigger RoutedEvent="FrameworkElement.Loaded"><BeginStoryboard><Storyboard RepeatBehavior="Forever">
                  <DoubleAnimation Storyboard.TargetName="Orbit2" Storyboard.TargetProperty="Angle" From="360" To="0" Duration="0:0:18"/>
                </Storyboard></BeginStoryboard></EventTrigger>
                </Ellipse.Triggers>
              </Ellipse>
              <Ellipse x:Name="Orb" Width="132" Height="132" Stroke="#2E2E2E" StrokeThickness="1" Fill="#0C0C0C"/>
              <Ellipse x:Name="ScanRing" Width="156" Height="156" Stroke="#FFFFFF" StrokeThickness="2.5" StrokeDashArray="55 200" StrokeDashCap="Round" Opacity="0" RenderTransformOrigin="0.5,0.5"/>
              <Grid x:Name="Radar" Width="130" Height="130" Opacity="0" RenderTransformOrigin="0.5,0.5">
                <Grid.RenderTransform><RotateTransform x:Name="RadarSpin"/></Grid.RenderTransform>
                <Path Data="M 65,65 L 65,0 A 65,65 0 0 1 121,32 Z">
                  <Path.Fill>
                    <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                      <GradientStop Color="#00FFFFFF" Offset="0"/>
                      <GradientStop Color="#55FFFFFF" Offset="1"/>
                    </LinearGradientBrush>
                  </Path.Fill>
                </Path>
              </Grid>
              <Path x:Name="OrbIcon" Data="M 4,22 L 18,36 L 46,8" Stroke="#FFFFFF" StrokeThickness="4" StrokeStartLineCap="Round" StrokeEndLineCap="Round" StrokeLineJoin="Round" Width="50" Height="44" HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Grid>
            <TextBlock x:Name="StatusText" Text="Protegido" FontSize="30" FontWeight="Light" Foreground="#FFFFFF" HorizontalAlignment="Center" Margin="0,14,0,4"/>
            <TextBlock x:Name="StatusSub" Text="nenhuma ameaça detectada" FontSize="12" Foreground="#6E6E6E" HorizontalAlignment="Center" MaxWidth="600" TextTrimming="CharacterEllipsis"/>

            <StackPanel Orientation="Horizontal" HorizontalAlignment="Center" Margin="0,22,0,0">
              <Button x:Name="BtnQuick" Content="Verificação rápida" Style="{StaticResource Primary}"/>
              <Button x:Name="BtnFull" Content="Completa" Style="{StaticResource Ghost}" Margin="10,0,0,0"/>
              <Button x:Name="BtnStop" Content="Parar" Style="{StaticResource Ghost}" Margin="10,0,0,0" Visibility="Collapsed"/>
            </StackPanel>

            <StackPanel x:Name="ScanPanel" Visibility="Collapsed" Margin="0,16,0,0" Width="300">
              <Border x:Name="ScanBar" Height="2" Background="#1F1F1F" ClipToBounds="True">
                <Rectangle Width="90" Fill="#FFFFFF" HorizontalAlignment="Left">
                  <Rectangle.RenderTransform><TranslateTransform x:Name="BarMove" X="-90"/></Rectangle.RenderTransform>
                  <Rectangle.Triggers>
                    <EventTrigger RoutedEvent="FrameworkElement.Loaded">
                      <BeginStoryboard><Storyboard RepeatBehavior="Forever">
                        <DoubleAnimation Storyboard.TargetName="BarMove" Storyboard.TargetProperty="X" From="-90" To="300" Duration="0:0:1.2">
                          <DoubleAnimation.EasingFunction><SineEase EasingMode="EaseInOut"/></DoubleAnimation.EasingFunction>
                        </DoubleAnimation>
                      </Storyboard></BeginStoryboard>
                    </EventTrigger>
                  </Rectangle.Triggers>
                </Rectangle>
              </Border>
              <TextBlock x:Name="ScanPct" Text="0%" FontSize="16" FontWeight="Light" Foreground="#FFFFFF" HorizontalAlignment="Center" Margin="0,6,0,0"/>
              <TextBlock x:Name="ScanFile" FontSize="10" Foreground="#6E6E6E" Margin="0,8,0,0" TextTrimming="CharacterEllipsis"/>
            </StackPanel>

            <StackPanel HorizontalAlignment="Center" Margin="0,20,0,0">
            </StackPanel>
          </StackPanel>

          <UniformGrid Grid.Row="1" Columns="3">
            <Border x:Name="Card1" Style="{StaticResource Card}" Opacity="0">
              <Border.RenderTransform><TranslateTransform/></Border.RenderTransform>
              <StackPanel>
                <TextBlock Text="Arquivos" FontSize="10" Foreground="#6E6E6E"/>
                <TextBlock x:Name="StatFiles" Text="0" FontSize="28" FontWeight="Light" Foreground="#FFFFFF" Margin="0,2,0,0"/>
              </StackPanel>
            </Border>
            <Border x:Name="Card2" Style="{StaticResource Card}" Opacity="0">
              <Border.RenderTransform><TranslateTransform/></Border.RenderTransform>
              <StackPanel>
                <TextBlock Text="Ameaças" FontSize="10" Foreground="#6E6E6E"/>
                <TextBlock x:Name="StatThreats" Text="0" FontSize="28" FontWeight="Light" Foreground="#FFFFFF" Margin="0,2,0,0"/>
              </StackPanel>
            </Border>
            <Border x:Name="Card3" Style="{StaticResource Card}" Opacity="0">
              <Border.RenderTransform><TranslateTransform/></Border.RenderTransform>
              <StackPanel>
                <TextBlock Text="Quarentena" FontSize="10" Foreground="#6E6E6E"/>
                <TextBlock x:Name="StatQuarantine" Text="0" FontSize="28" FontWeight="Light" Foreground="#FFFFFF" Margin="0,2,0,0"/>
              </StackPanel>
            </Border>
          </UniformGrid>
        </Grid>

        <Grid x:Name="PageQuarantine" Visibility="Collapsed">
          <Grid.RenderTransform><TranslateTransform/></Grid.RenderTransform>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <TextBlock Text="Quarentena" FontSize="26" FontWeight="Light" Foreground="#FFFFFF"/>
          <Border Grid.Row="1" Style="{StaticResource Card}" Margin="0,16" Padding="8">
            <ListBox x:Name="QuarList" Background="Transparent" BorderThickness="0" FontSize="11"/>
          </Border>
          <StackPanel Grid.Row="2" Orientation="Horizontal">
            <Button x:Name="BtnRestore" Content="Restaurar" Style="{StaticResource Primary}"/>
            <Button x:Name="BtnDelete" Content="Excluir" Style="{StaticResource Ghost}" Margin="10,0,0,0"/>
          </StackPanel>
        </Grid>

        <Grid x:Name="PageLogs" Visibility="Collapsed">
          <Grid.RenderTransform><TranslateTransform/></Grid.RenderTransform>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
          </Grid.RowDefinitions>
          <TextBlock Text="Histórico" FontSize="26" FontWeight="Light" Foreground="#FFFFFF"/>
          <Border Grid.Row="1" Style="{StaticResource Card}" Margin="0,16,0,0" Padding="14">
            <TextBox x:Name="LogBox" Background="Transparent" BorderThickness="0" Foreground="#9A9A9A"
                     FontFamily="Cascadia Mono, Consolas" FontSize="11" IsReadOnly="True" AcceptsReturn="True"
                     VerticalScrollBarVisibility="Auto" TextWrapping="Wrap"/>
          </Border>
        </Grid>

        <Grid x:Name="PageProcesses" Visibility="Collapsed">
          <Grid.RenderTransform><TranslateTransform/></Grid.RenderTransform>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <Grid>
            <TextBlock Text="Processos" FontSize="26" FontWeight="Light" Foreground="#FFFFFF"/>
            <Button x:Name="BtnRefreshProcesses" Content="Atualizar" Style="{StaticResource Ghost}" HorizontalAlignment="Right" VerticalAlignment="Center"/>
          </Grid>
          <Border Grid.Row="1" Style="{StaticResource Card}" Margin="0,16" Padding="8">
            <ListBox x:Name="ProcList" Background="Transparent" BorderThickness="0" FontSize="11"/>
          </Border>
          <Grid Grid.Row="2">
            <Button x:Name="BtnKillProcess" Content="Encerrar processo" Style="{StaticResource Primary}" HorizontalAlignment="Left"/>
            <TextBlock Text="⚠ = executando de pasta suspeita (Temp / Downloads)" FontSize="10" Foreground="#6E6E6E" VerticalAlignment="Center" HorizontalAlignment="Right"/>
          </Grid>
        </Grid>

        <Grid x:Name="PageStartup" Visibility="Collapsed">
          <Grid.RenderTransform><TranslateTransform/></Grid.RenderTransform>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <Grid>
            <TextBlock Text="Inicialização" FontSize="26" FontWeight="Light" Foreground="#FFFFFF"/>
            <Button x:Name="BtnRefreshStartup" Content="Atualizar" Style="{StaticResource Ghost}" HorizontalAlignment="Right" VerticalAlignment="Center"/>
          </Grid>
          <Border Grid.Row="1" Style="{StaticResource Card}" Margin="0,16" Padding="8">
            <ListBox x:Name="StartupList" Background="Transparent" BorderThickness="0" FontSize="11"/>
          </Border>
          <Grid Grid.Row="2">
            <Button x:Name="BtnRemoveStartup" Content="Remover selecionado" Style="{StaticResource Primary}" HorizontalAlignment="Left"/>
            <TextBlock Text="Arquivos vão para a quarentena · entradas do registro são removidas e logadas" FontSize="10" Foreground="#6E6E6E" VerticalAlignment="Center" HorizontalAlignment="Right"/>
          </Grid>
        </Grid>

        <Grid x:Name="PageNetwork" Visibility="Collapsed">
          <Grid.RenderTransform><TranslateTransform/></Grid.RenderTransform>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
          </Grid.RowDefinitions>
          <Grid>
            <TextBlock Text="Rede" FontSize="26" FontWeight="Light" Foreground="#FFFFFF"/>
            <Button x:Name="BtnRefreshNetwork" Content="Atualizar" Style="{StaticResource Ghost}" HorizontalAlignment="Right" VerticalAlignment="Center"/>
          </Grid>
          <Border Grid.Row="1" Style="{StaticResource Card}" Margin="0,16,0,0" Padding="8">
            <ListBox x:Name="NetList" Background="Transparent" BorderThickness="0" FontSize="11"/>
          </Border>
        </Grid>

        <Grid x:Name="PageCleanup" Visibility="Collapsed">
          <Grid.RenderTransform><TranslateTransform/></Grid.RenderTransform>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
            <RowDefinition Height="Auto"/>
          </Grid.RowDefinitions>
          <Grid>
            <TextBlock Text="Limpeza" FontSize="26" FontWeight="Light" Foreground="#FFFFFF"/>
            <TextBlock x:Name="CleanupTotal" Text="Total: ..." FontSize="12" Foreground="#6E6E6E" HorizontalAlignment="Right" VerticalAlignment="Center"/>
          </Grid>
          <Border Grid.Row="1" Style="{StaticResource Card}" Margin="0,16" Padding="8">
            <ListBox x:Name="CleanupList" Background="Transparent" BorderThickness="0" FontSize="11" SelectionMode="Multiple"/>
          </Border>
          <StackPanel Grid.Row="2" Orientation="Horizontal">
            <Button x:Name="BtnRefreshCleanup" Content="Recalcular" Style="{StaticResource Ghost}"/>
            <Button x:Name="BtnCleanup" Content="Apagar selecionados" Style="{StaticResource Primary}" Margin="10,0,0,0"/>
          </StackPanel>
        </Grid>

        <Grid x:Name="PageSystem" Visibility="Collapsed">
          <Grid.RenderTransform><TranslateTransform/></Grid.RenderTransform>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
          </Grid.RowDefinitions>
          <TextBlock Text="Sistema" FontSize="26" FontWeight="Light" Foreground="#FFFFFF"/>
          <Border Grid.Row="1" Style="{StaticResource Card}" Margin="0,16,0,0" Padding="16">
            <Grid>
              <Grid.RowDefinitions>
                <RowDefinition Height="Auto"/>
                <RowDefinition Height="*"/>
                <RowDefinition Height="Auto"/>
              </Grid.RowDefinitions>
              <Canvas x:Name="GraphCanvas" Height="300" ClipToBounds="True" Background="Transparent">
                <Line X1="0" Y1="0" X2="700" Y2="0" Stroke="#141414" StrokeThickness="1"/>
                <Line X1="0" Y1="75" X2="700" Y2="75" Stroke="#141414" StrokeThickness="1"/>
                <Line X1="0" Y1="150" X2="700" Y2="150" Stroke="#141414" StrokeThickness="1"/>
                <Line X1="0" Y1="225" X2="700" Y2="225" Stroke="#141414" StrokeThickness="1"/>
                <Line X1="0" Y1="299" X2="700" Y2="299" Stroke="#141414" StrokeThickness="1"/>
                <Line X1="0" Y1="0" X2="0" Y2="300" Stroke="#0E0E0E" StrokeThickness="1"/>
                <Line X1="140" Y1="0" X2="140" Y2="300" Stroke="#0E0E0E" StrokeThickness="1"/>
                <Line X1="280" Y1="0" X2="280" Y2="300" Stroke="#0E0E0E" StrokeThickness="1"/>
                <Line X1="420" Y1="0" X2="420" Y2="300" Stroke="#0E0E0E" StrokeThickness="1"/>
                <Line X1="560" Y1="0" X2="560" Y2="300" Stroke="#0E0E0E" StrokeThickness="1"/>
                <Line X1="699" Y1="0" X2="699" Y2="300" Stroke="#0E0E0E" StrokeThickness="1"/>
                <Polygon x:Name="CpuArea" Fill="#14FFFFFF"/>
                <Polygon x:Name="RamArea" Fill="#0FFFFFFF"/>
                <Polygon x:Name="DiskArea" Fill="#0AFFFFFF"/>
                <Polyline x:Name="CpuLine" Stroke="#FFFFFF" StrokeThickness="1.5"/>
                <Polyline x:Name="RamLine" Stroke="#B0B0B0" StrokeThickness="1.5"/>
                <Polyline x:Name="DiskLine" Stroke="#6A6A6A" StrokeThickness="1.5"/>
                <Ellipse x:Name="CpuDot" Width="5" Height="5" Fill="#FFFFFF"/>
                <Ellipse x:Name="RamDot" Width="5" Height="5" Fill="#B0B0B0"/>
                <Ellipse x:Name="DiskDot" Width="5" Height="5" Fill="#6A6A6A"/>
                <TextBlock Text="100" FontSize="8" Foreground="#333333" Canvas.Left="4" Canvas.Top="2"/>
                <TextBlock Text="75" FontSize="8" Foreground="#333333" Canvas.Left="4" Canvas.Top="77"/>
                <TextBlock Text="50" FontSize="8" Foreground="#333333" Canvas.Left="4" Canvas.Top="152"/>
                <TextBlock Text="25" FontSize="8" Foreground="#333333" Canvas.Left="4" Canvas.Top="227"/>
                <TextBlock Text="0" FontSize="8" Foreground="#333333" Canvas.Left="4" Canvas.Top="288"/>
                <Line x:Name="GraphCursor" X1="0" X2="0" Y1="0" Y2="300" Stroke="#666666" StrokeDashArray="2 4" Visibility="Collapsed"/>
                <TextBlock x:Name="GraphHover" Text="" FontSize="10" Foreground="#9A9A9A" Visibility="Collapsed"/>
              </Canvas>
              <StackPanel Grid.Row="2" Orientation="Horizontal" Margin="0,12,0,0">
                <TextBlock x:Name="CpuVal" Text="CPU 0%" FontSize="12" Foreground="#FFFFFF" Width="130"/>
                <TextBlock x:Name="RamVal" Text="RAM 0%" FontSize="12" Foreground="#B0B0B0" Width="130"/>
                <TextBlock x:Name="DiskVal" Text="Disco 0%" FontSize="12" Foreground="#6A6A6A"/>
              </StackPanel>
            </Grid>
          </Border>
        </Grid>

        <Grid x:Name="PageSettings" Visibility="Collapsed">
          <Grid.RenderTransform><TranslateTransform/></Grid.RenderTransform>
          <Grid.RowDefinitions>
            <RowDefinition Height="Auto"/>
            <RowDefinition Height="*"/>
          </Grid.RowDefinitions>
          <TextBlock Text="Ajustes" FontSize="26" FontWeight="Light" Foreground="#FFFFFF"/>
          <ScrollViewer Grid.Row="1" Margin="0,16,0,0" VerticalScrollBarVisibility="Auto">
            <StackPanel>
              <Border Style="{StaticResource Card}" Margin="0,0,0,10" Padding="18,14">
                <StackPanel>
                  <TextBlock Text="Módulos" FontSize="12" Foreground="#FFFFFF" Margin="0,0,0,10"/>
                  <CheckBox x:Name="ChkRealtime" Content="Proteção em tempo real" Style="{StaticResource Switch}"/>
                  <CheckBox x:Name="ChkProcess" Content="Verificar processos ao escanear" Style="{StaticResource Switch}" IsChecked="True"/>
                  <CheckBox x:Name="ChkSchedule" Content="Verificação diária às 12:00" Style="{StaticResource Switch}"/>
                  <StackPanel Orientation="Horizontal" Margin="0,12,0,0">
                    <PasswordBox x:Name="PwdQuarantine" Width="200" Height="28" Background="#0A0A0A" Foreground="#FFFFFF" BorderBrush="#1F1F1F" Padding="8,5" FontSize="11" VerticalAlignment="Center" ToolTip="Senha para restaurar ou excluir itens da quarentena (vazio remove a senha)"/>
                    <Button x:Name="BtnSavePassword" Content="Senha da quarentena" Style="{StaticResource Ghost}" Margin="10,0,0,0"/>
                  </StackPanel>
                </StackPanel>
              </Border>
              <Border Style="{StaticResource Card}" Margin="0,0,0,10" Padding="18,14">
                <StackPanel>
                  <TextBlock Text="Pastas extras de verificação" FontSize="12" Foreground="#FFFFFF" Margin="0,0,0,10"/>
                  <ListBox x:Name="FolderList" Height="110" Background="#0A0A0A" BorderBrush="#1F1F1F" FontSize="11"/>
                  <StackPanel Orientation="Horizontal" Margin="0,10,0,0">
                    <Button x:Name="BtnAddFolder" Content="Adicionar pasta" Style="{StaticResource Ghost}"/>
                    <Button x:Name="BtnRemoveFolder" Content="Remover" Style="{StaticResource Ghost}" Margin="10,0,0,0"/>
                  </StackPanel>
                </StackPanel>
              </Border>
              <Border Style="{StaticResource Card}" Padding="18,14">
                <StackPanel>
                  <TextBlock Text="Efeitos" FontSize="12" Foreground="#FFFFFF" Margin="0,0,0,10"/>
                  <CheckBox x:Name="ChkParticles" Content="Partículas de fundo" Style="{StaticResource Switch}" IsChecked="True"/>
                </StackPanel>
              </Border>
            </StackPanel>
          </ScrollViewer>
        </Grid>
      </Grid>

      <StackPanel Grid.Column="1" Orientation="Horizontal" HorizontalAlignment="Right" VerticalAlignment="Top" Margin="0,14,14,0">
        <Button x:Name="BtnMin" Content="─" Style="{StaticResource WinBtn}"/>
        <Button x:Name="BtnClose" Content="✕" Style="{StaticResource WinBtn}" Margin="6,0,0,0"/>
      </StackPanel>

      <Border x:Name="Toast" Grid.Column="1" VerticalAlignment="Top" HorizontalAlignment="Center" Margin="0,14,0,0" Background="#FFFFFF" CornerRadius="17" Padding="18,8" Opacity="0" IsHitTestVisible="False">
        <Border.RenderTransform><TranslateTransform/></Border.RenderTransform>
        <TextBlock x:Name="ToastText" Foreground="#000000" FontWeight="SemiBold" MaxWidth="500" TextTrimming="CharacterEllipsis"/>
      </Border>

      <Border x:Name="Splash" Grid.ColumnSpan="2" CornerRadius="20" RenderTransformOrigin="0.5,0.5">
        <Border.Background>
          <RadialGradientBrush>
            <GradientStop Color="#0C0C0C" Offset="0"/>
            <GradientStop Color="#000000" Offset="1"/>
          </RadialGradientBrush>
        </Border.Background>
        <Border.RenderTransform><ScaleTransform/></Border.RenderTransform>
        <Grid>
          <Ellipse x:Name="SplashHalo" Width="620" Height="620" HorizontalAlignment="Center" VerticalAlignment="Center" Opacity="0" IsHitTestVisible="False">
            <Ellipse.Fill>
              <RadialGradientBrush>
                <GradientStop Color="#0FFFFFFF" Offset="0"/>
                <GradientStop Color="#04FFFFFF" Offset="0.45"/>
                <GradientStop Color="#00FFFFFF" Offset="1"/>
              </RadialGradientBrush>
            </Ellipse.Fill>
          </Ellipse>

          <StackPanel VerticalAlignment="Center" HorizontalAlignment="Center" Width="420">
            <Grid Width="158" Height="158" HorizontalAlignment="Center" Margin="0,0,0,22">
              <Ellipse Width="158" Height="158" Stroke="#111111" StrokeThickness="1"/>
              <Ellipse x:Name="SplashRing1" Width="158" Height="158" Stroke="#3C3C3C" StrokeThickness="1" StrokeDashArray="2 11" RenderTransformOrigin="0.5,0.5" Opacity="0.9">
                <Ellipse.RenderTransform><RotateTransform/></Ellipse.RenderTransform>
              </Ellipse>
              <Ellipse x:Name="SplashRing2" Width="128" Height="128" Stroke="#202020" StrokeThickness="1" StrokeDashArray="46 12 8 12" RenderTransformOrigin="0.5,0.5">
                <Ellipse.RenderTransform><RotateTransform/></Ellipse.RenderTransform>
              </Ellipse>
              <Ellipse Width="96" Height="96" Fill="#0A0A0A" Stroke="#1A1A1A" StrokeThickness="1"/>
              <Image x:Name="SplashImage" Width="80" Height="80" Opacity="0" RenderTransformOrigin="0.5,0.5" RenderOptions.BitmapScalingMode="HighQuality">
                <Image.RenderTransform><ScaleTransform/></Image.RenderTransform>
              </Image>
            </Grid>

            <TextBlock x:Name="SplashLogo" FontSize="32" FontWeight="Bold" Opacity="0" HorizontalAlignment="Center">
              <TextBlock.RenderTransform><TranslateTransform/></TextBlock.RenderTransform>
              <TextBlock.Effect><DropShadowEffect Color="#FFFFFF" BlurRadius="18" ShadowDepth="0" Opacity="0.28"/></TextBlock.Effect>
              <Run Text="Ysy" Foreground="#FFFFFF"/><Run Text=".security" Foreground="#5E5E5E"/>
            </TextBlock>
            <TextBlock x:Name="SplashSub" Text="minimal endpoint guard" FontSize="11" Foreground="#6E6E6E" Opacity="0" HorizontalAlignment="Center" Margin="0,7,0,0">
              <TextBlock.RenderTransform><TranslateTransform/></TextBlock.RenderTransform>
            </TextBlock>

            <Rectangle x:Name="SplashLine" Width="0" Height="1" HorizontalAlignment="Center" Margin="0,20,0,0">
              <Rectangle.Fill>
                <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                  <GradientStop Color="#00FFFFFF" Offset="0"/>
                  <GradientStop Color="#3A3A3A" Offset="0.5"/>
                  <GradientStop Color="#00FFFFFF" Offset="1"/>
                </LinearGradientBrush>
              </Rectangle.Fill>
            </Rectangle>

            <Border Height="2" Width="340" Background="#111111" CornerRadius="1" HorizontalAlignment="Center" Margin="0,22,0,0" ClipToBounds="True">
              <Rectangle x:Name="SplashBar" Width="0" Height="2" HorizontalAlignment="Left">
                <Rectangle.Fill>
                  <LinearGradientBrush StartPoint="0,0" EndPoint="1,0">
                    <GradientStop Color="#FFFFFF" Offset="0"/>
                    <GradientStop Color="#BDBDBD" Offset="1"/>
                  </LinearGradientBrush>
                </Rectangle.Fill>
                <Rectangle.Effect><DropShadowEffect Color="#FFFFFF" BlurRadius="8" ShadowDepth="0" Opacity="0.55"/></Rectangle.Effect>
              </Rectangle>
            </Border>
            <Grid Width="340" Margin="0,8,0,0">
              <TextBlock x:Name="SplashPhase" Text="iniciando" FontSize="9" Foreground="#8A8A8A" HorizontalAlignment="Left"/>
              <TextBlock x:Name="SplashPct" Text="0%" FontSize="9" Foreground="#5A5A5A" HorizontalAlignment="Right"/>
            </Grid>

            <StackPanel x:Name="SplashLog" Width="340" Margin="0,18,0,0"/>

            <TextBlock x:Name="SplashVersion" Text="v1.5 · wpf · powershell 5.1" FontSize="9" Foreground="#3A3A3A" HorizontalAlignment="Center" Margin="0,22,0,0" Opacity="0"/>
          </StackPanel>
        </Grid>
      </Border>
    </Grid>
  </Border>
</Window>
'@

$reader = New-Object System.Xml.XmlNodeReader $xaml
$window = [Windows.Markup.XamlReader]::Load($reader)

# ------------------------------------------------------------------ refs
$refs = @{}
foreach ($n in 'Fx','Spot','Side','Hero','Card1','Card2','Card3','SideLogo','SplashImage','SplashRing1','SplashRing2','SplashHalo','SplashBar','SplashPct','SplashPhase','SplashLog','SplashVersion','Radar','ScanPct','Toast','ToastText','NavIndicator','Root','Splash','SplashLogo','SplashSub','SplashLine','OrbZone','BtnMin','BtnClose','NavHome','NavProcesses','NavStartup','NavNetwork','NavCleanup','NavSystem','NavSettings','NavQuarantine','NavLogs','PageHome','PageProcesses','PageStartup','PageNetwork','PageCleanup','PageSystem','PageSettings','PageQuarantine','PageLogs',
              'DefenderText','Orb','ScanRing','OrbIcon','StatusText','StatusSub','BtnQuick','BtnFull','BtnStop',
              'ChkRealtime','ChkProcess','ChkSchedule','ChkParticles','ScanPanel','ScanBar','ScanFile','StatFiles','StatThreats','StatQuarantine','QuarList','BtnRestore','BtnDelete','LogBox',
              'ProcList','BtnKillProcess','BtnRefreshProcesses','StartupList','BtnRefreshStartup','BtnRemoveStartup','NetList','BtnRefreshNetwork','Wave1','Wave2','CleanupList','CleanupTotal','BtnCleanup','BtnRefreshCleanup','FolderList','BtnAddFolder','BtnRemoveFolder','PwdQuarantine','BtnSavePassword','CpuLine','RamLine','DiskLine','CpuVal','RamVal','DiskVal','GraphCanvas','CpuArea','RamArea','DiskArea','CpuDot','RamDot','DiskDot','GraphCursor','GraphHover') {
  $refs[$n] = $window.FindName($n)
}

# arrastar a janela
$refs.Root.Add_MouseLeftButtonDown({
  param($s, $e)
  if ($e.ButtonState -eq [System.Windows.Input.MouseButtonState]::Pressed -and
      $e.OriginalSource.GetType().Name -notmatch 'Button|CheckBox|ListBox|TextBox|ScrollBar|Thumb') {
    $window.DragMove()
  }
})

$refs.BtnClose.Add_Click({
  # fechamento pedido: o watchdog recebe a ordem de parar antes da porta fechar
  Stop-YsyWatchdog
  $window.Close()
})
$refs.BtnMin.Add_Click({ $window.WindowState = 'Minimized' })

# esc minimiza — a janela não tem barra de título
$window.Add_KeyDown({
  param($s, $e)
  if ($e.Key -eq [System.Windows.Input.Key]::Escape) { $window.WindowState = 'Minimized' }
})

# ------------------------------------------------------------------ agendador (ações com atraso)
$script:Deferred = @()
function Invoke-Later([int]$ms, [scriptblock]$action) {
  $script:Deferred += @{ Due = [DateTime]::UtcNow.AddMilliseconds($ms); Action = $action }
}
$script:DeferTimer = New-Object System.Windows.Threading.DispatcherTimer
$script:DeferTimer.Interval = [TimeSpan]::FromMilliseconds(80)
$script:DeferTimer.Add_Tick({
  if ($script:Deferred.Count -eq 0) { return }
  $now = [DateTime]::UtcNow
  $keep = @()
  foreach ($d in $script:Deferred) {
    if ($now -ge $d.Due) { try { & $d.Action } catch {} } else { $keep += $d }
  }
  $script:Deferred = $keep
})
$script:DeferTimer.Start()

# ------------------------------------------------------------------ defender (em segundo plano)
# Get-MpComputerStatus pode levar segundos em máquina com o Defender ativo.
# Roda num runspace próprio: a janela abre antes de a resposta chegar.
$script:DefenderLine = 'defender: consultando...'
$script:DefPS = $null
$script:DefHandle = $null
try {
  $script:DefPS = [powershell]::Create()
  $script:DefPS.AddScript({
      try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        $rt = if ($mp.RealTimeProtectionEnabled) { 'ON' } else { 'OFF' }
        'defender: {0} · sig {1}' -f $rt, $mp.AntivirusSignatureVersion
      } catch { 'defender: indisponível' }
    }) | Out-Null
  $script:DefHandle = $script:DefPS.BeginInvoke()
} catch { $script:DefenderLine = 'defender: indisponível' }

function Update-DefenderLine {
  if (-not $script:DefPS) { return }
  if ($script:DefPS.InvocationStateInfo.State -ne [System.Management.Automation.PSInvocationState]::Completed) { return }
  try {
    $r = $script:DefPS.EndInvoke($script:DefHandle)
    if ($r -and $r.Count -gt 0) { $script:DefenderLine = [string]$r[0] }
  } catch { $script:DefenderLine = 'defender: indisponível' }
  try { $script:DefPS.Dispose() } catch {}
  $script:DefPS = $null
  $script:DefHandle = $null
  if ($refs.DefenderText) { $refs.DefenderText.Text = $script:DefenderLine }
}

# icone da janela / taskbar
$icoPath = Join-Path $AppRoot 'ysy.ico'
if (Test-Path $icoPath) {
  $stream = [IO.File]::OpenRead($icoPath)
  $decoder = New-Object System.Windows.Media.Imaging.IconBitmapDecoder($stream, [System.Windows.Media.Imaging.BitmapCreateOptions]::None, [System.Windows.Media.Imaging.BitmapCacheOption]::OnLoad)
  $window.Icon = $decoder.Frames[0]
  $stream.Close()
}

# logo
$logoPath = Join-Path $AppRoot 'logo.png'
if (Test-Path $logoPath) {
  $logo = New-Object System.Windows.Media.Imaging.BitmapImage ([Uri]$logoPath)
  $refs.SideLogo.Source = $logo
  $refs.SplashImage.Source = $logo
}

# partículas flutuando (duas camadas: fundo lento e frente rápida)
$script:ParticleDots = @()
function New-Particles {
  foreach ($d in $script:ParticleDots) { [void]$refs.Fx.Children.Remove($d) }
  $script:ParticleDots = @()
  $rnd = New-Object System.Random
  for ($i = 0; $i -lt 90; $i++) {
    $dot = New-Object System.Windows.Shapes.Ellipse
    $size = 1 + $rnd.NextDouble() * 2
    $dot.Width = $size; $dot.Height = $size
    $dot.Fill = [System.Windows.Media.Brushes]::White
    $dot.Opacity = 0.08 + $rnd.NextDouble() * 0.3
    [System.Windows.Controls.Canvas]::SetLeft($dot, $rnd.Next(0, 1030))
    $secs = 10 + $rnd.Next(0, 22)
    $fly = New-Object System.Windows.Media.Animation.DoubleAnimation 660, -10, ([TimeSpan]::FromSeconds($secs))
    $fly.RepeatBehavior = [System.Windows.Media.Animation.RepeatBehavior]::Forever
    $fly.BeginTime = [TimeSpan]::FromSeconds(-$rnd.Next(0, $secs))
    [void]$refs.Fx.Children.Add($dot)
    $dot.BeginAnimation([System.Windows.Controls.Canvas]::TopProperty, $fly)
    $script:ParticleDots += $dot
  }
}
# chamado depois que a janela está na tela (Start-Boot) — não atrasa o primeiro frame

# holofote segue o mouse
$refs.Root.Add_MouseMove({
  param($s, $e)
  $pos = $e.GetPosition($refs.Fx)
  [System.Windows.Controls.Canvas]::SetLeft($refs.Spot, $pos.X - 210)
  [System.Windows.Controls.Canvas]::SetTop($refs.Spot, $pos.Y - 210)
})

function Add-AnimatedItem($listBox, $item) {
  $index = $listBox.Items.Count
  $item.Opacity = 0
  [void]$listBox.Items.Add($item)
  $fade = New-Object System.Windows.Media.Animation.DoubleAnimation 0, 1, ([TimeSpan]::FromSeconds(0.25))
  $fade.BeginTime = [TimeSpan]::FromSeconds([math]::Min(0.5, $index * 0.012))
  $item.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $fade)
}

# ------------------------------------------------------------------ paleta de severidade
$script:SevColor = @{ critical='#FF4D4D'; high='#FF9F43'; medium='#FFD166'; low='#A8A8A8'; safe='#4ADE80' }
$script:SevTitle = @{ critical='AMEAÇA CRÍTICA'; high='RISCO ALTO'; medium='SUSPEITO'; low='ATENÇÃO'; safe='SEGURO' }
$script:SevRank  = @{ safe=0; low=1; medium=2; high=3; critical=4 }
$script:SevWord  = @{ critical='crítico'; high='alto'; medium='médio'; low='baixo'; safe='nenhum' }

function Get-YsyBrush([string]$hex) {
  return [System.Windows.Media.Brush]([System.Windows.Media.BrushConverter]::new().ConvertFromString($hex))
}
function Get-SevBrush([string]$sev) {
  $hex = $script:SevColor[$sev]; if (-not $hex) { $hex = '#A8A8A8' }
  return Get-YsyBrush $hex
}

function Show-Toast([string]$text, [string]$Severity = 'safe') {
  $refs.ToastText.Text = $text
  if ($Severity -eq 'safe') {
    $refs.Toast.Background   = Get-YsyBrush '#FFFFFF'
    $refs.Toast.BorderBrush  = Get-YsyBrush '#FFFFFF'
    $refs.Toast.BorderThickness = [System.Windows.Thickness]::new(0)
    $refs.ToastText.Foreground = Get-YsyBrush '#000000'
  } else {
    $refs.Toast.Background   = Get-YsyBrush '#0A0A0A'
    $refs.Toast.BorderBrush  = Get-SevBrush $Severity
    $refs.Toast.BorderThickness = [System.Windows.Thickness]::new(1)
    $refs.ToastText.Foreground = Get-YsyBrush '#FFFFFF'
  }
  $anim = New-Object System.Windows.Media.Animation.DoubleAnimationUsingKeyFrames
  foreach ($k in @(@(0, 0), @(1, 0.28), @(1, 2.9), @(0, 3.3))) {
    $frame = New-Object System.Windows.Media.Animation.LinearDoubleKeyFrame $k[0], ([System.Windows.Media.Animation.KeyTime]::FromTimeSpan([TimeSpan]::FromSeconds($k[1])))
    [void]$anim.KeyFrames.Add($frame)
  }
  $refs.Toast.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $anim)
  $drop = New-Object System.Windows.Media.Animation.DoubleAnimation -20, 0, ([TimeSpan]::FromSeconds(0.4))
  $refs.Toast.RenderTransform.BeginAnimation([System.Windows.Media.TranslateTransform]::YProperty, $drop)
}

# ------------------------------------------------------------------ notificações (canto inferior direito)
# Cada aviso é uma janela própria, transparente e sem foco, que sobe do canto
# inferior direito e empilha. Severidade define a cor da barra e do progresso.
$script:Notifs     = New-Object System.Collections.ArrayList
$script:NotifMax   = 4
$script:NotifWidth = 378
$script:NotifGap   = 9

# a cor da severidade nunca pinta o cartÃ£o inteiro: aparece sÃ³ na marca,
# no anel, na linha de varredura e no fio de progresso.
function Get-YsyColor([string]$hex) {
  return [System.Windows.Media.ColorConverter]::ConvertFromString($hex)
}

function Update-NotifStack {
  param([bool]$Animate = $true)
  $wa = [System.Windows.SystemParameters]::WorkArea
  $y = $wa.Bottom - 16
  for ($i = $script:Notifs.Count - 1; $i -ge 0; $i--) {
    $n = $script:Notifs[$i]
    $h = [double]$n.Height
    if ($h -le 0) { $h = 96 }
    $y = $y - $h
    $w = $n.Win
    if ($w) {
      if ($Animate) {
        $a = New-Object System.Windows.Media.Animation.DoubleAnimation
        $a.To = $y
        $a.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(420)
        $ease = New-Object System.Windows.Media.Animation.QuinticEase
        $ease.EasingMode = 'EaseOut'
        $a.EasingFunction = $ease
        $w.BeginAnimation([System.Windows.Window]::TopProperty, $a)
      } else {
        $w.BeginAnimation([System.Windows.Window]::TopProperty, $null)
        $w.Top = $y
      }
    }
    $y = $y - $script:NotifGap
  }
}

function Remove-Notif($n) {
  if (-not $n) { return }
  if ($n.Dying) { return }
  $idx = $script:Notifs.IndexOf($n)
  if ($idx -lt 0) { return }
  $n.Dying = $true
  [void]$script:Notifs.RemoveAt($idx)

  $w = $n.Win
  $n.Win = $null
  Update-NotifStack $false

  if ($w) {
    $left = $w.Left
    if ($left -lt 0) { $left = 0 }

    $fade = New-Object System.Windows.Media.Animation.DoubleAnimation
    $fade.To = 0
    $fade.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(220)
    $fe = New-Object System.Windows.Media.Animation.CubicEase
    $fe.EasingMode = 'EaseIn'
    $fade.EasingFunction = $fe
    $w.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $fade)

    $slide = New-Object System.Windows.Media.Animation.DoubleAnimation
    $slide.To = $left + 16
    $slide.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(240)
    $slide.EasingFunction = $fe
    $w.BeginAnimation([System.Windows.Window]::LeftProperty, $slide)

    $close = { try { $w.Close() } catch {} }.GetNewClosure()
    Invoke-Later 260 $close
  }
}

function Show-YsyNotification {
  param(
    [ValidateSet('critical', 'high', 'medium', 'low', 'safe')][string]$Severity = 'medium',
    [string]$Headline = '',
    [string]$Target = '',
    [string]$Detail = '',
    [int]$Seconds = 8
  )

  $hex = $script:SevColor[$Severity]
  if (-not $hex) { $hex = '#A8A8A8' }
  $accent      = Get-YsyBrush $hex
  $accentColor = Get-YsyColor $hex
  $accentDim   = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.Color]::FromArgb(90, $accentColor.R, $accentColor.G, $accentColor.B))
  $accentFaint = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.Color]::FromArgb(26, $accentColor.R, $accentColor.G, $accentColor.B))
  $title = if ($Headline) { $Headline } else { $script:SevTitle[$Severity] }

  while ($script:Notifs.Count -ge $script:NotifMax) { Remove-Notif $script:Notifs[0] }

  $wa = [System.Windows.SystemParameters]::WorkArea
  $targetLeft = $wa.Right - $script:NotifWidth - 16

  $win = New-Object System.Windows.Window
  $win.WindowStyle      = 'None'
  $win.AllowsTransparency = $true
  $win.Background       = [System.Windows.Media.Brushes]::Transparent
  $win.Topmost          = $true
  $win.ShowInTaskbar    = $false
  $win.ShowActivated    = $false
  $win.ResizeMode       = 'NoResize'
  $win.SizeToContent    = 'Height'
  $win.Width            = $script:NotifWidth
  $win.Opacity          = 0
  $win.Left             = $targetLeft + 26
  $win.Top              = $wa.Bottom + 60

  # ---------------- cartÃ£o: preto, fio de 1px, canto 15
  $card = New-Object System.Windows.Controls.Border
  $card.Background      = Get-YsyBrush '#0A0A0A'
  $card.BorderBrush     = Get-YsyBrush '#1F1F1F'
  $card.BorderThickness = [System.Windows.Thickness]::new(1)
  $card.CornerRadius    = [System.Windows.CornerRadius]::new(15)
  $card.Cursor          = [System.Windows.Input.Cursors]::Hand
  $card.SnapsToDevicePixels = $true

  $lift  = New-Object System.Windows.Media.TranslateTransform
  $scale = New-Object System.Windows.Media.ScaleTransform 0.965, 0.965
  $group = New-Object System.Windows.Media.TransformGroup
  [void]$group.Children.Add($scale)
  [void]$group.Children.Add($lift)
  $card.RenderTransform = $group
  $card.RenderTransformOrigin = [System.Windows.Point]::new(1, 1)

  $shell = New-Object System.Windows.Controls.Grid
  $shell.ClipToBounds = $false

  # brilho superior de 1px: dÃ¡ o relevo do painel
  $sheen = New-Object System.Windows.Controls.Border
  $shBrush = New-Object System.Windows.Media.LinearGradientBrush
  $shBrush.StartPoint = [System.Windows.Point]::new(0, 0)
  $shBrush.EndPoint   = [System.Windows.Point]::new(1, 0)
  [void]$shBrush.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromArgb(22, 255, 255, 255)), 0))
  [void]$shBrush.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromArgb(8, 255, 255, 255)), 0.55))
  [void]$shBrush.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromArgb(0, 255, 255, 255)), 1))
  $sheen.Background   = $shBrush
  $sheen.Height       = 1
  $sheen.Margin       = [System.Windows.Thickness]::new(16, 0, 16, 0)
  $sheen.VerticalAlignment = 'Top'
  [void]$shell.Children.Add($sheen)

  $grid = New-Object System.Windows.Controls.Grid
  $r0 = New-Object System.Windows.Controls.RowDefinition
  $r0.Height = [System.Windows.GridLength]::new(1, [System.Windows.GridUnitType]::Auto)
  $r1 = New-Object System.Windows.Controls.RowDefinition
  $r1.Height = [System.Windows.GridLength]::new(1)
  [void]$grid.RowDefinitions.Add($r0)
  [void]$grid.RowDefinitions.Add($r1)

  $c0 = New-Object System.Windows.Controls.ColumnDefinition
  $c0.Width = [System.Windows.GridLength]::new(62)
  $c1 = New-Object System.Windows.Controls.ColumnDefinition
  $c1.Width = [System.Windows.GridLength]::new(1, [System.Windows.GridUnitType]::Star)
  [void]$grid.ColumnDefinitions.Add($c0)
  [void]$grid.ColumnDefinitions.Add($c1)

  # ---------------- selo de status: escudo, não bolinha
  $sealHost = New-Object System.Windows.Controls.Grid
  $sealHost.Width  = 30
  $sealHost.Height = 30
  $sealHost.VerticalAlignment = 'Center'
  $sealHost.HorizontalAlignment = 'Center'

  # halo que respira atrás do selo
  $halo = New-Object System.Windows.Shapes.Ellipse
  $halo.Width = 48; $halo.Height = 48
  $rg = New-Object System.Windows.Media.RadialGradientBrush
  [void]$rg.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromArgb(64, $accentColor.R, $accentColor.G, $accentColor.B)), 0))
  [void]$rg.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromArgb(16, $accentColor.R, $accentColor.G, $accentColor.B)), 0.58))
  [void]$rg.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromArgb(0, $accentColor.R, $accentColor.G, $accentColor.B)), 1))
  $halo.Fill = $rg
  $halo.Opacity = 0.30
  [void]$sealHost.Children.Add($halo)

  # interior do escudo: um véu da cor, quase invisível
  $nbFill = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.Color]::FromArgb(24, $accentColor.R, $accentColor.G, $accentColor.B))
  $nbFill.Opacity = 0

  # escudo em traço de 1,25, do mesmo peso do fio do cartão
  $nbShield = New-Object System.Windows.Shapes.Path
  $nbShield.Data = [System.Windows.Media.Geometry]::Parse('M 15,2.4 L 26.2,6.8 L 26.2,15 C 26.2,21.7 21.6,26.1 15,27.6 C 8.4,26.1 3.8,21.7 3.8,15 L 3.8,6.8 Z')
  $nbShield.Stroke = $accent
  $nbShield.StrokeThickness = 1.25
  $nbShield.StrokeLineJoin = 'Round'
  $nbShield.StrokeStartLineCap = 'Round'
  $nbShield.StrokeEndLineCap = 'Round'
  $nbShield.Fill = $nbFill
  $nbShield.Width = 30
  $nbShield.Height = 30
  $nbShield.Stretch = 'None'
  $nbShield.HorizontalAlignment = 'Center'
  $nbShield.VerticalAlignment = 'Center'
  $nbShield.SnapsToDevicePixels = $true
  $nbDraw = New-Object System.Windows.Media.DoubleCollection
  [void]$nbDraw.Add(62)
  [void]$nbDraw.Add(62)
  $nbShield.StrokeDashArray = $nbDraw
  $nbShield.StrokeDashOffset = 62
  [void]$sealHost.Children.Add($nbShield)

  # glifo dentro do escudo: visto quando está limpo, exclamação quando tem algo
  $nbGlyph = New-Object System.Windows.Controls.Grid
  $nbGlyph.Width = 30
  $nbGlyph.Height = 30
  $nbGlyph.Opacity = 0
  $nbGlyph.RenderTransformOrigin = [System.Windows.Point]::new(0.5, 0.5)
  $nbGScale = New-Object System.Windows.Media.ScaleTransform 0.72, 0.72
  $nbGlyph.RenderTransform = $nbGScale
  [void]$sealHost.Children.Add($nbGlyph)

  $nbMark = New-Object System.Windows.Shapes.Path
  if ($Severity -eq 'safe') {
    $nbMark.Data = [System.Windows.Media.Geometry]::Parse('M 9.9,15.3 L 13.7,19.1 L 20.4,10.7')
  } else {
    $nbMark.Data = [System.Windows.Media.Geometry]::Parse('M 15,9.7 L 15,17.7')
  }
  $nbMark.Stroke = $accent
  $nbMark.StrokeThickness = 1.7
  $nbMark.StrokeLineJoin = 'Round'
  $nbMark.StrokeStartLineCap = 'Round'
  $nbMark.StrokeEndLineCap = 'Round'
  [void]$nbGlyph.Children.Add($nbMark)

  if ($Severity -ne 'safe') {
    $nbDot = New-Object System.Windows.Shapes.Ellipse
    $nbDot.Width = 2.4
    $nbDot.Height = 2.4
    $nbDot.Fill = $accent
    $nbDot.HorizontalAlignment = 'Center'
    $nbDot.VerticalAlignment = 'Top'
    $nbDot.Margin = [System.Windows.Thickness]::new(0, 20.2, 0, 0)
    [void]$nbGlyph.Children.Add($nbDot)
  }

  [System.Windows.Controls.Grid]::SetColumn($sealHost, 0)
  [void]$grid.Children.Add($sealHost)

  # ---------------- texto
  $col = New-Object System.Windows.Controls.StackPanel
  $col.Margin = [System.Windows.Thickness]::new(2, 13, 16, 13)
  [System.Windows.Controls.Grid]::SetColumn($col, 1)

  $head = New-Object System.Windows.Controls.Grid

  $tick = New-Object System.Windows.Controls.Border
  $tick.Width = 2
  $tick.Height = 8
  $tick.CornerRadius = [System.Windows.CornerRadius]::new(1)
  $tick.Background = $accent
  $tick.VerticalAlignment = 'Center'
  $tick.HorizontalAlignment = 'Left'

  $lbl = New-Object System.Windows.Controls.TextBlock
  $lbl.Text = $title
  $lbl.FontSize = 9
  $lbl.FontWeight = 'SemiBold'
  $lbl.Foreground = Get-YsyBrush '#7A7A7A'
  $lbl.Margin = [System.Windows.Thickness]::new(9, 0, 0, 0)
  $lbl.VerticalAlignment = 'Center'
  [void]$head.Children.Add($tick)
  [void]$head.Children.Add($lbl)

  $stamp = New-Object System.Windows.Controls.TextBlock
  $stamp.Text = (Get-Date -Format 'HH:mm')
  $stamp.FontSize = 9
  $stamp.Foreground = Get-YsyBrush '#454545'
  $stamp.HorizontalAlignment = 'Right'
  $stamp.VerticalAlignment = 'Center'
  [void]$head.Children.Add($stamp)
  [void]$col.Children.Add($head)

  if ($Target) {
    $tbTarget = New-Object System.Windows.Controls.TextBlock
    $tbTarget.Text = $Target
    $tbTarget.FontSize = 13
    $tbTarget.FontWeight = 'SemiBold'
    $tbTarget.Foreground = Get-YsyBrush '#FFFFFF'
    $tbTarget.TextTrimming = 'CharacterEllipsis'
    $tbTarget.TextWrapping = 'NoWrap'
    $tbTarget.MaxWidth = 292
    $tbTarget.HorizontalAlignment = 'Left'
    $tbTarget.Margin = [System.Windows.Thickness]::new(0, 6, 0, 0)
    [void]$col.Children.Add($tbTarget)
  }
  if ($Detail) {
    $tbDetail = New-Object System.Windows.Controls.TextBlock
    $tbDetail.Text = $Detail
    $tbDetail.FontSize = 11
    $tbDetail.LineHeight = 16
    $tbDetail.Foreground = Get-YsyBrush '#8C8C8C'
    $tbDetail.TextWrapping = 'Wrap'
    $tbDetail.MaxWidth = 292
    $tbDetail.Margin = [System.Windows.Thickness]::new(0, 3, 0, 0)
    [void]$col.Children.Add($tbDetail)
  }

  [System.Windows.Controls.Grid]::SetRow($col, 0)
  [void]$grid.Children.Add($col)

  # ---------------- fio de progresso (1px, some para a direita)
  $track = New-Object System.Windows.Controls.Border
  $track.Background = Get-YsyBrush '#131313'
  $track.ClipToBounds = $true
  [System.Windows.Controls.Grid]::SetRow($track, 1)

  $bar = New-Object System.Windows.Shapes.Rectangle
  $bar.Height = 1
  $bar.HorizontalAlignment = 'Left'
  $bar.Width = $script:NotifWidth
  $bar.Fill = $accent
  $bar.Opacity = 0.75
  $track.Child = $bar
  [void]$grid.Children.Add($track)

  # linha de varredura: 1px que corre pelo topo ao aparecer
  $sweepLine = New-Object System.Windows.Controls.Border
  $sweepLine.Height = 1
  $sweepLine.VerticalAlignment = 'Top'
  $sweepLine.Margin = [System.Windows.Thickness]::new(1, 1, 1, 0)
  $sw = New-Object System.Windows.Media.LinearGradientBrush
  $sw.StartPoint = [System.Windows.Point]::new(0, 0)
  $sw.EndPoint   = [System.Windows.Point]::new(1, 0)
  [void]$sw.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromArgb(0, $accentColor.R, $accentColor.G, $accentColor.B)), 0))
  [void]$sw.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromArgb(190, $accentColor.R, $accentColor.G, $accentColor.B)), 0.72))
  [void]$sw.GradientStops.Add((New-Object System.Windows.Media.GradientStop ([System.Windows.Media.Color]::FromArgb(0, $accentColor.R, $accentColor.G, $accentColor.B)), 1))
  $sweepLine.Background = $sw
  $sweepScale = New-Object System.Windows.Media.ScaleTransform 0, 1
  $sweepLine.RenderTransform = $sweepScale
  $sweepLine.RenderTransformOrigin = [System.Windows.Point]::new(0, 0.5)
  $sweepLine.Opacity = 0
  [void]$grid.Children.Add($sweepLine)

  $card.Child = $grid
  [void]$shell.Children.Add($card)
  $win.Content = $shell

  $win.Show()

  $h = [double]$win.ActualHeight
  if ($h -le 0) { $h = 96 }

  $entry = @{
    Win    = $win
    Root   = $card
    Height = $h
    Until  = [DateTime]::UtcNow.AddSeconds($Seconds)
    Dying  = $false
  }
  [void]$script:Notifs.Add($entry)
  $win.Tag = $entry
  $card.Tag = $entry

  Update-NotifStack $true

  # ---------------- entrada: desliza da direita, cresce do canto, varre o topo
  $easeO = New-Object System.Windows.Media.Animation.QuinticEase
  $easeO.EasingMode = 'EaseOut'
  $easeOI = New-Object System.Windows.Media.Animation.CubicEase
  $easeOI.EasingMode = 'EaseOut'

  $fade = New-Object System.Windows.Media.Animation.DoubleAnimation
  $fade.To = 1
  $fade.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(190)
  $win.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $fade)

  $slideX = New-Object System.Windows.Media.Animation.DoubleAnimation
  $slideX.To = $targetLeft
  $slideX.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(480)
  $slideX.EasingFunction = $easeO
  $win.BeginAnimation([System.Windows.Window]::LeftProperty, $slideX)

  foreach ($prop in @([System.Windows.Media.ScaleTransform]::ScaleXProperty, [System.Windows.Media.ScaleTransform]::ScaleYProperty)) {
    $sc = New-Object System.Windows.Media.Animation.DoubleAnimation
    $sc.To = 1
    $sc.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(520)
    $sc.EasingFunction = $easeO
    $scale.BeginAnimation($prop, $sc)
  }
  $lift.Y = 8
  $liftAnim = New-Object System.Windows.Media.Animation.DoubleAnimation
  $liftAnim.To = 0
  $liftAnim.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(520)
  $liftAnim.EasingFunction = $easeO
  $lift.BeginAnimation([System.Windows.Media.TranslateTransform]::YProperty, $liftAnim)

  $sweepOpacity = New-Object System.Windows.Media.Animation.DoubleAnimationUsingKeyFrames
  foreach ($k in @(@(0.0, 0.0), @(0.08, 1.0), @(0.62, 1.0), @(1.0, 0.0))) {
    $kf = New-Object System.Windows.Media.Animation.LinearDoubleKeyFrame $k[1], ([System.Windows.Media.Animation.KeyTime]::FromTimeSpan([TimeSpan]::FromSeconds($k[0] * 1.5)))
    [void]$sweepOpacity.KeyFrames.Add($kf)
  }
  $sweepLine.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $sweepOpacity)

  $sweepRun = New-Object System.Windows.Media.Animation.DoubleAnimation
  $sweepRun.To = 1
  $sweepRun.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(900)
  $easeSweep = New-Object System.Windows.Media.Animation.CubicEase
  $easeSweep.EasingMode = 'EaseInOut'
  $sweepRun.EasingFunction = $easeSweep
  $sweepScale.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleXProperty, $sweepRun)

  # selo: o escudo se desenha, o véu sobe, o glifo entra depois
  $nbDrawAnim = New-Object System.Windows.Media.Animation.DoubleAnimation
  $nbDrawAnim.From = 62
  $nbDrawAnim.To = 0
  $nbDrawAnim.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(640)
  $nbEase = New-Object System.Windows.Media.Animation.CubicEase
  $nbEase.EasingMode = 'EaseOut'
  $nbDrawAnim.EasingFunction = $nbEase
  $nbShield.BeginAnimation([System.Windows.Shapes.Path]::StrokeDashOffsetProperty, $nbDrawAnim)

  $nbFillIn = New-Object System.Windows.Media.Animation.DoubleAnimation
  $nbFillIn.To = 1
  $nbFillIn.BeginTime = [TimeSpan]::FromMilliseconds(360)
  $nbFillIn.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(600)
  $nbFillIn.EasingFunction = $nbEase
  $nbFill.BeginAnimation([System.Windows.Media.Brush]::OpacityProperty, $nbFillIn)

  $nbGlyphIn = New-Object System.Windows.Media.Animation.DoubleAnimation
  $nbGlyphIn.To = 1
  $nbGlyphIn.BeginTime = [TimeSpan]::FromMilliseconds(430)
  $nbGlyphIn.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(300)
  $nbGlyphIn.EasingFunction = $nbEase
  $nbGlyph.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $nbGlyphIn)

  foreach ($prop in @([System.Windows.Media.ScaleTransform]::ScaleXProperty, [System.Windows.Media.ScaleTransform]::ScaleYProperty)) {
    $nbGA = New-Object System.Windows.Media.Animation.DoubleAnimation
    $nbGA.To = 1
    $nbGA.BeginTime = [TimeSpan]::FromMilliseconds(430)
    $nbGA.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(440)
    $nbGA.EasingFunction = $easeO
    $nbGScale.BeginAnimation($prop, $nbGA)
  }

  $haloPulse = New-Object System.Windows.Media.Animation.DoubleAnimation
  $haloPulse.From = 0.32
  $haloPulse.To = 0.66
  $haloPulse.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(2600)
  $haloPulse.AutoReverse = $true
  $haloPulse.RepeatBehavior = [System.Windows.Media.Animation.RepeatBehavior]::Forever
  $pulseEase = New-Object System.Windows.Media.Animation.SineEase
  $pulseEase.EasingMode = 'EaseInOut'
  $haloPulse.EasingFunction = $pulseEase
  $halo.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $haloPulse)

  $sweep = New-Object System.Windows.Media.Animation.DoubleAnimation
  $sweep.From = $script:NotifWidth
  $sweep.To = 0
  $sweep.Duration = [System.Windows.Duration][TimeSpan]::FromSeconds($Seconds)
  $bar.BeginAnimation([System.Windows.Shapes.Rectangle]::WidthProperty, $sweep)

  # ---------------- hover: levanta, acende a borda e o anel
  $borderBrush = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.Color]::FromRgb(0x1F, 0x1F, 0x1F))
  $card.BorderBrush = $borderBrush

  $card.Add_MouseEnter({
    param($s, $e)
    $n = $s.DataContext
    $t = 240
    $hoverUp = New-Object System.Windows.Media.Animation.DoubleAnimation -3, 0, ([TimeSpan]::FromMilliseconds(220))
    $he = New-Object System.Windows.Media.Animation.CubicEase
    $he.EasingMode = 'EaseOut'
    $hoverUp.EasingFunction = $he
    $s.RenderTransform.Children[1].BeginAnimation([System.Windows.Media.TranslateTransform]::YProperty, $hoverUp)

    $cb = New-Object System.Windows.Media.Animation.ColorAnimation
    $cb.To = [System.Windows.Media.Color]::FromRgb(0x3A, 0x3A, 0x3A)
    $cb.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds($t)
    $s.BorderBrush.BeginAnimation([System.Windows.Media.SolidColorBrush]::ColorProperty, $cb)
  })

  $card.Add_MouseLeave({
    param($s, $e)
    $hoverDown = New-Object System.Windows.Media.Animation.DoubleAnimation 0, 0, ([TimeSpan]::FromMilliseconds(280))
    $he = New-Object System.Windows.Media.Animation.CubicEase
    $he.EasingMode = 'EaseOut'
    $hoverDown.EasingFunction = $he
    $s.RenderTransform.Children[1].BeginAnimation([System.Windows.Media.TranslateTransform]::YProperty, $hoverDown)

    $cb = New-Object System.Windows.Media.Animation.ColorAnimation
    $cb.To = [System.Windows.Media.Color]::FromRgb(0x1F, 0x1F, 0x1F)
    $cb.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(280)
    $s.BorderBrush.BeginAnimation([System.Windows.Media.SolidColorBrush]::ColorProperty, $cb)
  })

  $card.Add_MouseLeftButtonDown({ param($s, $e) Remove-Notif $s.Tag })
  $win.Add_MouseLeftButtonDown({ param($s, $e) Remove-Notif $s.Tag })

  if ($Severity -eq 'critical') { try { [System.Media.SystemSounds]::Hand.Play() } catch {} }
  elseif ($Severity -eq 'high') { try { [System.Media.SystemSounds]::Exclamation.Play() } catch {} }
}

$script:NotifSweep = New-Object System.Windows.Threading.DispatcherTimer
$script:NotifSweep.Interval = [TimeSpan]::FromMilliseconds(240)
$script:NotifSweep.Add_Tick({
  if ($script:Notifs.Count -eq 0) { return }
  $now = [DateTime]::UtcNow
  foreach ($n in @($script:Notifs)) {
    if (-not $n.Dying -and $now -ge $n.Until) { Remove-Notif $n }
  }
})
$script:NotifSweep.Start()


# orbe = iniciar verificação rápida
$refs.OrbZone.Add_MouseLeftButtonDown({ param($s, $e) $e.Handled = $true })   # senão o DragMove engole o clique
$refs.OrbZone.Add_MouseLeftButtonUp({ if (-not $script:ScanPS) { Start-YsyScan 'quick' } })

# ------------------------------------------------------------------ boot / splash
# O splash é dirigido por script, em etapas. Cada etapa acende uma linha do log
# de carga, marca a anterior com ✓ e empurra a barra de progresso.
$script:BootRows  = @()
$script:BootIdx   = -1
$script:BootBusy  = $false
$script:BootDone  = $false
$script:BootSteps = @(
  @{ Phase = 'núcleo';      Pct = 14 },
  @{ Phase = 'assinaturas'; Pct = 32 },
  @{ Phase = 'módulos';     Pct = 50 },
  @{ Phase = 'defender';    Pct = 68 },
  @{ Phase = 'interface';   Pct = 86 },
  @{ Phase = 'pronto';      Pct = 100 }
)

function Get-BootLine([int]$i) {
  switch ($i) {
    0 { return 'runtime wpf · powershell 5.1 · sessão sta' }
    1 {
      $n = 0
      try {
        $s = Get-Content (Join-Path $script:AppRoot 'signatures.json') -Raw | ConvertFrom-Json
        $n = @($s.known_hashes.PSObject.Properties).Count
      } catch {}
      return ('assinaturas compiladas · {0} hash · 20 extensões' -f $n)
    }
    2 { return 'módulos · verificação · tempo real · quarentena' }
    3 { Update-DefenderLine; return $script:DefenderLine }
    4 { return 'montando painel · fonte · ícones' }
    5 { return 'proteção ativa · pronto' }
  }
  return ''
}

function Add-BootRow([string]$text) {
  $row = New-Object System.Windows.Controls.StackPanel
  $row.Orientation = 'Horizontal'
  $row.Margin = [System.Windows.Thickness]::new(0, 0, 0, 6)
  $row.Opacity = 0

  $mark = New-Object System.Windows.Controls.TextBlock
  $mark.Text = '·'
  $mark.FontSize = 10
  $mark.Width = 16
  $mark.Foreground = Get-YsyBrush '#3A3A3A'
  $mark.VerticalAlignment = 'Center'

  $tb = New-Object System.Windows.Controls.TextBlock
  $tb.Text = $text
  $tb.FontSize = 10
  $tb.Foreground = Get-YsyBrush '#7A7A7A'
  $tb.TextTrimming = 'CharacterEllipsis'
  $tb.MaxWidth = 320
  $tb.VerticalAlignment = 'Center'

  [void]$row.Children.Add($mark)
  [void]$row.Children.Add($tb)
  [void]$refs.SplashLog.Children.Add($row)
  $script:BootRows += @{ Row = $row; Mark = $mark; Text = $tb }

  $fade = New-Object System.Windows.Media.Animation.DoubleAnimation 0, 1, ([TimeSpan]::FromSeconds(0.22))
  $row.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $fade)
}

function Set-BootProgress([int]$pct) {
  $a = New-Object System.Windows.Media.Animation.DoubleAnimation
  $a.To = [double](340 * $pct / 100)
  $a.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(280)
  $ease = New-Object System.Windows.Media.Animation.CubicEase
  $ease.EasingMode = 'EaseInOut'
  $a.EasingFunction = $ease
  $refs.SplashBar.BeginAnimation([System.Windows.FrameworkElement]::WidthProperty, $a)
  $refs.SplashPct.Text = '{0}%' -f $pct
}

function End-Splash {
  if ($script:BootDone) { return }
  $script:BootDone = $true
  try { $script:BootTimer.Stop() } catch {}

  $ease = New-Object System.Windows.Media.Animation.CubicEase
  $ease.EasingMode = 'EaseIn'
  $fade = New-Object System.Windows.Media.Animation.DoubleAnimation 1, 0, ([TimeSpan]::FromSeconds(0.45))
  $fade.EasingFunction = $ease
  $refs.Splash.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $fade)
  $zoom = New-Object System.Windows.Media.Animation.DoubleAnimation 1, 1.02, ([TimeSpan]::FromSeconds(0.45))
  $zoom.EasingFunction = $ease
  $refs.Splash.RenderTransform.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleXProperty, $zoom)
  $refs.Splash.RenderTransform.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleYProperty, $zoom)
  Invoke-Later 470 { $refs.Splash.Visibility = 'Collapsed' }

  $items = @(
    @{ El = $refs.Side;  Delay = 0;   Dist = 16 },
    @{ El = $refs.Hero;  Delay = 70;  Dist = 18 },
    @{ El = $refs.Card1; Delay = 150; Dist = 18 },
    @{ El = $refs.Card2; Delay = 215; Dist = 18 },
    @{ El = $refs.Card3; Delay = 280; Dist = 18 }
  )
  foreach ($it in $items) {
    $el = $it.El
    if (-not $el) { continue }
    $f = New-Object System.Windows.Media.Animation.DoubleAnimation 0, 1, ([TimeSpan]::FromSeconds(0.5))
    $f.BeginTime = [TimeSpan]::FromMilliseconds($it.Delay)
    $el.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $f)
    $t = New-Object System.Windows.Media.Animation.DoubleAnimation $it.Dist, 0, ([TimeSpan]::FromSeconds(0.6))
    $t.BeginTime = [TimeSpan]::FromMilliseconds($it.Delay)
    $te = New-Object System.Windows.Media.Animation.CubicEase
    $te.EasingMode = 'EaseOut'
    $t.EasingFunction = $te
    $el.RenderTransform.BeginAnimation([System.Windows.Media.TranslateTransform]::YProperty, $t)
  }

  # menu entra item a item, depois da cascata do painel
  $navOrder = @($refs.NavHome, $refs.NavProcesses, $refs.NavStartup, $refs.NavNetwork, $refs.NavCleanup, $refs.NavSystem, $refs.NavSettings, $refs.NavQuarantine, $refs.NavLogs)
  for ($i = 0; $i -lt $navOrder.Count; $i++) {
    $el = $navOrder[$i]
    if (-not $el) { continue }
    $nf = New-Object System.Windows.Media.Animation.DoubleAnimation 0, 1, ([TimeSpan]::FromSeconds(0.4))
    $nf.BeginTime = [TimeSpan]::FromMilliseconds(120 + $i * 42)
    $nf.EasingFunction = $te
    $el.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $nf)
  }
  if ($script:DefenderLine) { $refs.DefenderText.Text = $script:DefenderLine }
}

function Start-Boot {
  if ($script:BootBusy) { return }
  $script:BootBusy = $true

  # traz a janela para frente mesmo quando quem lançou não tem direito de foco
  try {
    $window.Activate()
    $window.Topmost = $true
    Invoke-Later 400 { $window.Topmost = $false }
  } catch {}

  if ($script:Config.particles) { try { New-Particles } catch {} }
  try { Update-QuarantineList } catch {}

  # proteção entra em cena junto com a interface
  try { Install-YsyContextMenu } catch {}
  try { Update-YsySignatures } catch {}
  try { Start-YsyWatchdog } catch {}
  try { Register-YsySecurityCenter } catch {}
  if ($script:Config.protect_running -and -not $refs.ChkRealtime.IsChecked) {
    try { $refs.ChkRealtime.IsChecked = $true } catch {}
  }

  # halo: entra e fica respirando devagar
  $halo = New-Object System.Windows.Media.Animation.DoubleAnimation 0, 1, ([TimeSpan]::FromSeconds(1.6))
  $halo.AutoReverse = $true
  $halo.RepeatBehavior = [System.Windows.Media.Animation.RepeatBehavior]::Forever
  $refs.SplashHalo.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $halo)

  # anéis girando
  $r1 = New-Object System.Windows.Media.Animation.DoubleAnimation 0, 360, ([TimeSpan]::FromSeconds(9))
  $r1.RepeatBehavior = [System.Windows.Media.Animation.RepeatBehavior]::Forever
  $refs.SplashRing1.RenderTransform.BeginAnimation([System.Windows.Media.RotateTransform]::AngleProperty, $r1)
  $r2 = New-Object System.Windows.Media.Animation.DoubleAnimation 360, 0, ([TimeSpan]::FromSeconds(14))
  $r2.RepeatBehavior = [System.Windows.Media.Animation.RepeatBehavior]::Forever
  $refs.SplashRing2.RenderTransform.BeginAnimation([System.Windows.Media.RotateTransform]::AngleProperty, $r2)

  # logo entra com mola
  $back = New-Object System.Windows.Media.Animation.BackEase
  $back.EasingMode = 'EaseOut'
  $back.Amplitude = 0.5
  $sx = New-Object System.Windows.Media.Animation.DoubleAnimation 0.55, 1, ([TimeSpan]::FromSeconds(0.85))
  $sx.EasingFunction = $back
  $refs.SplashImage.RenderTransform.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleXProperty, $sx)
  $refs.SplashImage.RenderTransform.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleYProperty, $sx)
  $fo = New-Object System.Windows.Media.Animation.DoubleAnimation 0, 1, ([TimeSpan]::FromSeconds(0.5))
  $refs.SplashImage.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $fo)

  # nome, subtítulo, régua e versão
  foreach ($it in @(
      @{ El = $refs.SplashLogo;    D = 260; Y = 16; S = 0.55 },
      @{ El = $refs.SplashSub;     D = 380; Y = 10; S = 0.5 },
      @{ El = $refs.SplashVersion; D = 620; Y = 0;  S = 0.5 })) {
    $f = New-Object System.Windows.Media.Animation.DoubleAnimation 0, 1, ([TimeSpan]::FromSeconds($it.S))
    $f.BeginTime = [TimeSpan]::FromMilliseconds($it.D)
    $it.El.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $f)
    if ($it.Y -gt 0 -and $it.El.RenderTransform) {
      $t = New-Object System.Windows.Media.Animation.DoubleAnimation $it.Y, 0, ([TimeSpan]::FromSeconds($it.S + 0.15))
      $t.BeginTime = [TimeSpan]::FromMilliseconds($it.D)
      $te = New-Object System.Windows.Media.Animation.CubicEase
      $te.EasingMode = 'EaseOut'
      $t.EasingFunction = $te
      $it.El.RenderTransform.BeginAnimation([System.Windows.Media.TranslateTransform]::YProperty, $t)
    }
  }
  $lineW = New-Object System.Windows.Media.Animation.DoubleAnimation
  $lineW.To = 200
  $lineW.BeginTime = [TimeSpan]::FromMilliseconds(480)
  $lineW.Duration = [System.Windows.Duration][TimeSpan]::FromMilliseconds(600)
  $le = New-Object System.Windows.Media.Animation.CubicEase
  $le.EasingMode = 'EaseInOut'
  $lineW.EasingFunction = $le
  $refs.SplashLine.BeginAnimation([System.Windows.FrameworkElement]::WidthProperty, $lineW)

  $script:BootTimer.Start()
}

$script:BootTimer = New-Object System.Windows.Threading.DispatcherTimer
$script:BootTimer.Interval = [TimeSpan]::FromMilliseconds(300)
$script:BootTimer.Add_Tick({
  $i = $script:BootIdx + 1
  if ($i -ge $script:BootSteps.Count) { $script:BootTimer.Stop(); return }

  if ($script:BootIdx -ge 0) {
    $prev = $script:BootRows[$script:BootIdx]
    $prev.Mark.Text = '✓'
    $prev.Mark.Foreground = Get-YsyBrush '#FFFFFF'
    $prev.Text.Foreground = Get-YsyBrush '#4E4E4E'
  }

  $script:BootIdx = $i
  $refs.SplashPhase.Text = $script:BootSteps[$i].Phase
  Add-BootRow (Get-BootLine $i)
  Set-BootProgress $script:BootSteps[$i].Pct

  if ($i -eq ($script:BootSteps.Count - 1)) {
    Invoke-Later 560 { End-Splash }
  }
})

# ------------------------------------------------------------------ animações
$script:SpinAnim = New-Object System.Windows.Media.Animation.DoubleAnimation 0, 360, ([TimeSpan]::FromSeconds(1.6))
$script:SpinAnim.RepeatBehavior = [System.Windows.Media.Animation.RepeatBehavior]::Forever
$refs.ScanRing.RenderTransform = New-Object System.Windows.Media.RotateTransform

# orbe respirando
$breath = New-Object System.Windows.Media.Animation.DoubleAnimation 0.65, 1, ([TimeSpan]::FromSeconds(2.2))
$breath.AutoReverse = $true
$breath.RepeatBehavior = [System.Windows.Media.Animation.RepeatBehavior]::Forever
$refs.Orb.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $breath)

function Set-OrbIcon([bool]$alert) {
  $d = if ($alert) { 'M 25,4 L 25,28 M 25,40 L 25,40.1' } else { 'M 4,22 L 18,36 L 46,8' }
  $refs.OrbIcon.Data = [System.Windows.Media.Geometry]::Parse($d)
}

function Start-ScanVisuals {
  $refs.ScanPct.Text = '0%'
  $refs.ScanFile.Text = ''
  $refs.Radar.Opacity = 1
  $sweep = New-Object System.Windows.Media.Animation.DoubleAnimation 0, 360, ([TimeSpan]::FromSeconds(2.2))
  $sweep.RepeatBehavior = [System.Windows.Media.Animation.RepeatBehavior]::Forever
  $refs.Radar.RenderTransform.BeginAnimation([System.Windows.Media.RotateTransform]::AngleProperty, $sweep)
  $refs.ScanRing.Opacity = 1
  $refs.ScanRing.RenderTransform.BeginAnimation([System.Windows.Media.RotateTransform]::AngleProperty, $script:SpinAnim)
  foreach ($pair in @(@($refs.Wave1, 0.0), @($refs.Wave2, 0.7))) {
    $el = $pair[0]; $delay = $pair[1]
    $sc = New-Object System.Windows.Media.Animation.DoubleAnimation 1, 2.4, ([TimeSpan]::FromSeconds(1.8))
    $sc.RepeatBehavior = [System.Windows.Media.Animation.RepeatBehavior]::Forever
    $sc.BeginTime = [TimeSpan]::FromSeconds($delay)
    $el.RenderTransform.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleXProperty, $sc)
    $el.RenderTransform.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleYProperty, $sc)
    $op = New-Object System.Windows.Media.Animation.DoubleAnimation 0.45, 0, ([TimeSpan]::FromSeconds(1.8))
    $op.RepeatBehavior = [System.Windows.Media.Animation.RepeatBehavior]::Forever
    $op.BeginTime = [TimeSpan]::FromSeconds($delay)
    $el.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $op)
  }
  $refs.ScanPanel.Visibility = 'Visible'
  $refs.BtnQuick.IsEnabled = $false
  $refs.BtnFull.IsEnabled = $false
  $refs.BtnStop.Visibility = 'Visible'
  $blink = New-Object System.Windows.Media.Animation.DoubleAnimation 1, 0.25, ([TimeSpan]::FromSeconds(0.8))
  $blink.AutoReverse = $true
  $blink.RepeatBehavior = [System.Windows.Media.Animation.RepeatBehavior]::Forever
  $refs.OrbIcon.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $blink)
  Set-OrbIcon $false
  $refs.StatusText.Text = 'Verificando...'
}
function Stop-ScanVisuals {
  foreach ($el in @($refs.Wave1, $refs.Wave2)) {
    $el.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $null)
    $el.RenderTransform.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleXProperty, $null)
    $el.RenderTransform.BeginAnimation([System.Windows.Media.ScaleTransform]::ScaleYProperty, $null)
    $el.Opacity = 0
  }
  $refs.Radar.Opacity = 0
  $refs.Radar.RenderTransform.BeginAnimation([System.Windows.Media.RotateTransform]::AngleProperty, $null)
  $refs.ScanRing.Opacity = 0
  $refs.ScanRing.RenderTransform.BeginAnimation([System.Windows.Media.RotateTransform]::AngleProperty, $null)
  $refs.ScanPanel.Visibility = 'Collapsed'
  $refs.BtnQuick.IsEnabled = $true
  $refs.BtnFull.IsEnabled = $true
  $refs.BtnStop.Visibility = 'Collapsed'
  $refs.OrbIcon.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $null)
}

# ------------------------------------------------------------------ navegação
function Show-Page([string]$name) {
  foreach ($p in 'PageHome','PageProcesses','PageStartup','PageNetwork','PageCleanup','PageSystem','PageSettings','PageQuarantine','PageLogs') {
    $el = $refs[$p]
    if ($p -eq $name) { $el.Visibility = 'Visible' } else { $el.Visibility = 'Collapsed' }
  }
  $navs = @{ PageHome = $refs.NavHome; PageProcesses = $refs.NavProcesses; PageStartup = $refs.NavStartup; PageNetwork = $refs.NavNetwork; PageCleanup = $refs.NavCleanup; PageSystem = $refs.NavSystem; PageSettings = $refs.NavSettings; PageQuarantine = $refs.NavQuarantine; PageLogs = $refs.NavLogs }
  $conv = [System.Windows.Media.BrushConverter]::new()
  foreach ($k in $navs.Keys) {
    $color = if ($k -eq $name) { '#FFFFFF' } else { '#7A7A7A' }
    if ($k -eq $name) { $navs[$k].Foreground = $conv.ConvertFromString($color) } else { $navs[$k].ClearValue([System.Windows.Controls.Control]::ForegroundProperty) }
  }
  # indicador desliza até o item (40 de altura + 4 de margem)
  $index = @{ PageHome = 0; PageProcesses = 1; PageStartup = 2; PageNetwork = 3; PageCleanup = 4; PageSystem = 5; PageSettings = 6; PageQuarantine = 7; PageLogs = 8 }[$name]
  $ease = New-Object System.Windows.Media.Animation.QuinticEase
  $ease.EasingMode = 'EaseOut'
  $slide = New-Object System.Windows.Media.Animation.DoubleAnimation
  $slide.To = $index * 44
  $slide.Duration = [System.Windows.Duration][TimeSpan]::FromSeconds(0.45)
  $slide.EasingFunction = $ease
  $refs.NavIndicator.RenderTransform.BeginAnimation([System.Windows.Media.TranslateTransform]::YProperty, $slide)
  # página entra com fade + subida
  $target = $refs[$name]
  $fade = New-Object System.Windows.Media.Animation.DoubleAnimation 0, 1, ([TimeSpan]::FromSeconds(0.3))
  $target.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $fade)
  $up = New-Object System.Windows.Media.Animation.DoubleAnimation 14, 0, ([TimeSpan]::FromSeconds(0.4))
  $up.EasingFunction = $ease
  $target.RenderTransform.BeginAnimation([System.Windows.Media.TranslateTransform]::YProperty, $up)
}
$refs.NavHome.Add_Click({ Show-Page 'PageHome' })
$refs.NavProcesses.Add_Click({ Show-Page 'PageProcesses'; Update-ProcessPage })
$refs.NavStartup.Add_Click({ Show-Page 'PageStartup'; Update-StartupPage })
$refs.NavNetwork.Add_Click({ Show-Page 'PageNetwork'; Update-NetworkPage })
$refs.NavCleanup.Add_Click({ Show-Page 'PageCleanup'; Update-CleanupPage })
$refs.NavSystem.Add_Click({ Show-Page 'PageSystem' })
$refs.NavSettings.Add_Click({ Show-Page 'PageSettings'; Update-FolderList })
$refs.NavQuarantine.Add_Click({ Show-Page 'PageQuarantine'; Update-QuarantineList })
$refs.NavLogs.Add_Click({ Show-Page 'PageLogs'; $refs.LogBox.Text = (Get-Content $script:LogFile -Tail 300 -ErrorAction SilentlyContinue) -join "`r`n"; $refs.LogBox.ScrollToEnd() })

# ------------------------------------------------------------------ worker de scan
$script:ScanWorker = {
  param($shared)
  $q = $shared.Queue

  try { $sig = Get-Content (Join-Path $shared.Root 'signatures.json') -Raw | ConvertFrom-Json } catch { $sig = $null }
  $hashes = @{}
  if ($sig -and $sig.known_hashes) { foreach ($p in $sig.known_hashes.PSObject.Properties) { $hashes[$p.Name.ToLower()] = $p.Value } }
  $maxMB = 200; if ($sig -and $sig.max_file_mb) { $maxMB = [int]$sig.max_file_mb }
  $maxBytes = [int64]$maxMB * 1MB

  # o motor de veredito é compartilhado com o Ysy.Scan.ps1 — uma regra só, num lugar só
  $detectPath = Join-Path $shared.Root 'Ysy.Detect.ps1'
  try { . $detectPath } catch {
    $q.Enqueue(@{ Kind='Fatal'; Text=('motor de veredito ausente: ' + $detectPath) })
    $q.Enqueue(@{ Kind='Done'; Count=0; Threats=0; MaxSeverity='safe'; Mode=$shared.Mode })
    return
  }

  $skip = @('Windows','WinSxS','$Recycle.Bin','System Volume Information','WindowsApps','node_modules','.git','quarantine')
  if ($sig -and $sig.skip_dirs) { $skip += @($sig.skip_dirs) }
  $skipRx = ($skip | ForEach-Object { '\\' + [regex]::Escape($_) + '\\' }) -join '|'
  $allow = @()
  if ($sig -and $sig.allow_paths) { $allow = @($sig.allow_paths) }

  $sevRank = @{ low = 1; medium = 2; high = 3; critical = 4 }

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

  function Test-Allowed([string]$path) {
    foreach ($a in $allow) {
      if (-not $a) { continue }
      if ($path -like $a) { return $true }
    }
    return $false
  }

  function Count-Files([string]$root) {
    $n = 0
    $stack = New-Object System.Collections.Stack
    $stack.Push($root)
    while ($stack.Count -gt 0) {
      $dir = [string]$stack.Pop()
      $di = $null
      try { $di = New-Object System.IO.DirectoryInfo $dir } catch { continue }
      try {
        foreach ($f in $di.EnumerateFiles()) {
          if ($f.Length -le $maxBytes -and $f.FullName -notmatch $skipRx) { $n++ }
        }
      } catch {}
      try {
        foreach ($d in $di.EnumerateDirectories()) {
          if ($d.FullName -match $skipRx) { continue }
          $stack.Push($d.FullName)
        }
      } catch {}
    }
    return $n
  }

  $threats = 0
  $maxSev  = 'safe'
  $maxRank = 0

  # ---------------- processos em execução
  if ($shared.ScanProcesses) {
    $q.Enqueue(@{ Kind='Progress'; File='verificando processos em execução...'; Count=0; Total=0 })
    $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path })
    foreach ($proc in $procs) {
      try {
        $ph = (Get-FileHash -LiteralPath $proc.Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
        if ($hashes.ContainsKey($ph)) {
          $threats++
          if (4 -gt $maxRank) { $maxRank = 4; $maxSev = 'critical' }
          $q.Enqueue(@{ Kind='Finding'; Path=$proc.Path; Severity='critical'; Threat=([string]$hashes[$ph]); Detail='processo em execução com hash conhecido' })
          continue
        }
        if ($proc.Path -match '\\AppData\\Local\\Temp\\|\\Downloads\\') {
          $v = Get-YsyVerdict -Path $proc.Path -Name $proc.Name -Kind 'process'
          if ($v.Severity -ne 'safe') {
            $threats++
            if ($sevRank[$v.Severity] -gt $maxRank) { $maxRank = $sevRank[$v.Severity]; $maxSev = $v.Severity }
            $q.Enqueue(@{ Kind='Finding'; Path=$proc.Path; Severity=$v.Severity; Threat=$v.Label; Detail=('score {0} — {1}' -f $v.Score, $v.Reasons) })
          }
        }
      } catch {}
    }
  }

  # ---------------- alvos
  if ($shared.Mode -eq 'quick') {
    $u = $env:USERPROFILE
    $targets = @("$u\Desktop", "$u\Downloads", $env:TEMP,
                 "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
                 "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")
  } else {
    $targets = @("$env:SystemDrive\")
    if (Test-Path 'J:\') { $targets += 'J:\' }
    if (Test-Path 'D:\') { $targets += 'D:\' }
  }
  if ($shared.ExtraFolders) { $targets += $shared.ExtraFolders }
  $targets = @($targets | Where-Object { $_ -and (Test-Path $_) } | Sort-Object { $_.Length } )
  $clean = @()
  foreach ($t in $targets) {
    $full = ''
    try { $full = [System.IO.Path]::GetFullPath($t).TrimEnd('\') } catch { continue }
    $dup = $false
    foreach ($k in $clean) {
      if ($full -eq $k -or $full.StartsWith($k + '\', [System.StringComparison]::OrdinalIgnoreCase)) { $dup = $true; break }
    }
    if (-not $dup) { $clean += $full }
  }
  $targets = $clean

  $q.Enqueue(@{ Kind='Progress'; File='mapeando arquivos...'; Count=0; Total=0 })
  $total = 0
  foreach ($t in $targets) { if (-not $shared.Stop) { $total += (Count-Files $t) } }
  $q.Enqueue(@{ Kind='Progress'; File='mapeando arquivos...'; Count=0; Total=$total })

  $count = 0
  foreach ($t in $targets) {
    if ($shared.Stop) { break }
    $stack = New-Object System.Collections.Stack
    $stack.Push($t)
    while ($stack.Count -gt 0 -and -not $shared.Stop) {
      $dir = [string]$stack.Pop()
      $di = $null
      try { $di = New-Object System.IO.DirectoryInfo $dir } catch { continue }

      $files = @()
      try { $files = @($di.EnumerateFiles()) } catch { $files = @() }

      foreach ($f in $files) {
        if ($shared.Stop) { break }
        if ($f.Length -gt $maxBytes) { continue }
        if ($f.FullName -match $skipRx) { continue }
        if ($f.FullName.StartsWith($shared.Root, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
        if ($allow.Count -gt 0 -and (Test-Allowed $f.FullName)) { continue }
        $count++

        $path = $f.FullName
        $name = $f.Name
        $ext  = ''
        try { $ext = [System.IO.Path]::GetExtension($name).ToLower() } catch {}

        # hash conhecido decide sozinho
        $hash = $null
        try { $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch { }

        if ($hash -and $hashes.ContainsKey($hash)) {
          $threats++
          if (4 -gt $maxRank) { $maxRank = 4; $maxSev = 'critical' }
          $id = [guid]::NewGuid().ToString('N')
          $dest = Join-Path $shared.Quarantine ($id + '.q')
          $label = [string]$hashes[$hash]
          try {
            Move-Item -LiteralPath $path -Destination $dest -Force -ErrorAction Stop
            @{ id = $id; original = $path; threat = $label; date = (Get-Date).ToString('s') } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $shared.Quarantine ($id + '.json'))
            $q.Enqueue(@{ Kind='Quarantined'; Path=$path; Severity='critical'; Threat=$label; Detail='hash idêntico a amostra conhecida' })
          } catch {
            $q.Enqueue(@{ Kind='Finding'; Path=$path; Severity='critical'; Threat=$label; Detail='hash conhecido · falha ao quarentenar' })
          }
          if ($count % 25 -eq 0) { $q.Enqueue(@{ Kind='Progress'; File=$path; Count=$count; Total=$total }) }
          continue
        }

        # veredito por combinação de sinais
        $head = ''
        $entropy = 0
        $sigStatus = ''
        if ($ext -match '^\.(ps1|vbs|vbe|bat|cmd|js|jse|wsf|hta|py|sh|psm1|psd1)$' -and $f.Length -lt 2MB) {
          $head = Read-Head $path 65536
        }
        if ($ext -match '^\.(exe|dll|scr|sys|ocx)$' -and $f.Length -gt 8192) {
          $entropy = Get-Entropy $path 32768
          if ($entropy -ge 7.2) {
            try { $sigStatus = [string](Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop).Status } catch { $sigStatus = '' }
          }
        }

        $v = Get-YsyVerdict -Path $path -Name $name -Length $f.Length -Head $head -Entropy $entropy -SignatureStatus $sigStatus
        if ($v.Severity -ne 'safe') {
          $threats++
          if ($sevRank[$v.Severity] -gt $maxRank) { $maxRank = $sevRank[$v.Severity]; $maxSev = $v.Severity }
          $detail = ('score {0} — {1}' -f $v.Score, $v.Reasons)
          $q.Enqueue(@{ Kind='Finding'; Path=$path; Severity=$v.Severity; Threat=$v.Label; Detail=$detail })
        }

        if ($count % 25 -eq 0) { $q.Enqueue(@{ Kind='Progress'; File=$path; Count=$count; Total=$total }) }
      }

      try {
        foreach ($d in $di.EnumerateDirectories()) {
          if ($d.FullName -match $skipRx) { continue }
          $stack.Push($d.FullName)
        }
      } catch {}
    }
  }

  # varredura completa inclui rootkits e setor de boot
  if ($shared.Mode -eq 'full') {
    try {
      . (Join-Path $shared.Root 'Ysy.Rootkit.ps1')
      foreach ($r in @(Invoke-YsyRootkitCheck -StateDir (Join-Path $env:LOCALAPPDATA 'Ysy'))) {
        if ($r.Severity -eq 'info') { $q.Enqueue(@{ Kind='Log'; Text=('deep: ' + $r.Detail) }); continue }
        $threats++
        if ($sevRank[$r.Severity] -gt $maxRank) { $maxRank = $sevRank[$r.Severity]; $maxSev = $r.Severity }
        $q.Enqueue(@{ Kind='Finding'; Path=$r.Path; Severity=$r.Severity; Threat=$r.Kind; Detail=$r.Detail })
      }
    } catch {}
  }

  $q.Enqueue(@{ Kind='Done'; Count=$count; Threats=$threats; MaxSeverity=$maxSev; Mode=$shared.Mode })
}

$refs.BtnQuick.Add_Click({ Start-YsyScan 'quick' })
$refs.BtnFull.Add_Click({ Start-YsyScan 'full' })
$refs.BtnStop.Add_Click({
  if ($script:ScanShared) { $script:ScanShared.Stop = $true }
  if ($script:ScanPS) { try { $script:ScanPS.Stop() } catch {} ; $script:ScanPS = $null }
  Stop-ScanVisuals
  $refs.StatusText.Text = 'Protegido'
  $refs.StatusSub.Text = 'verificação cancelada'
  Write-YsyLog 'verificação cancelada'
})

function Start-YsyScan([string]$mode) {
  if ($script:ScanPS) { return }
  Write-YsyLog ("verificação iniciada: " + $mode)
  try {
  $script:ScanShared = @{
    Root       = $script:AppRoot
    Mode       = $mode
    Queue      = $script:UiQueue
    Quarantine = $script:QuarantineDir
    ScanProcesses = [bool]$refs.ChkProcess.IsChecked
    ExtraFolders = @($script:Config.extra_folders)
    Stop       = $false
  }
  $script:FilesScanned = 0
  $script:Threats = 0
  $script:ScanStarted = [DateTime]::UtcNow
  $script:ScanMaxSeverity = 'safe'
  $script:ToastBudget = 6
  $script:ToastSkipped = 0
  $refs.StatFiles.Text = '0'
  $refs.StatThreats.Text = '0'
  $refs.ScanPct.Text = '0%'
  $refs.ScanFile.Text = ''
  $script:ScanPS = [powershell]::Create()
  $script:ScanPS.AddScript($script:ScanWorker).AddArgument($script:ScanShared) | Out-Null
  $script:ScanPS.BeginInvoke() | Out-Null
  Start-ScanVisuals
  } catch {
    Write-YsyLog ('falha ao iniciar verificação: ' + $_.Exception.Message)
    try { Stop-ScanVisuals } catch {}
    $script:ScanPS = $null
    $script:ScanShared = $null
  }
}

$script:RTWorker = {
  param($shared)
  $q = $shared.Queue
  $seen = @{}
  $sigCache = @{}

  # mesmo motor de veredito da varredura, para não acusar o que não é
  try { . (Join-Path $shared.Root 'Ysy.Detect.ps1') } catch { }

  function Read-HeadRT([string]$p, [int]$limit) {
    try {
      $fs = [System.IO.File]::Open($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
      try {
        $buf = New-Object byte[] $limit
        $n = $fs.Read($buf, 0, $limit)
        if ($n -le 0) { return '' }
        return [System.Text.Encoding]::UTF8.GetString($buf, 0, $n)
      } finally { $fs.Dispose() }
    } catch { return '' }
  }

  function Get-EntropyRT([string]$p, [int]$limit) {
    try {
      $fs = [System.IO.File]::Open($p, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
      try {
        $buf = New-Object byte[] $limit
        $n = $fs.Read($buf, 0, $limit)
        if ($n -le 0) { return 0 }
        $c = New-Object int[] 256
        for ($i = 0; $i -lt $n; $i++) { $c[$buf[$i]]++ }
        $e = 0.0
        for ($i = 0; $i -lt 256; $i++) { if ($c[$i] -gt 0) { $pp = $c[$i] / $n; $e -= $pp * [math]::Log($pp, 2) } }
        return [math]::Round($e, 2)
      } finally { $fs.Dispose() }
    } catch { return 0 }
  }

  function Get-SigStatus([string]$p) {
    if ($sigCache.ContainsKey($p)) { return $sigCache[$p] }
    $s = ''
    try { $s = [string](Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop).Status } catch { $s = '' }
    $sigCache[$p] = $s
    return $s
  }

  function Test-NewFile([string]$p) {
    if (-not $p) { return }
    $fi = $null
    try { $fi = Get-Item -LiteralPath $p -Force -ErrorAction Stop } catch { return }
    if ($fi.PSIsContainer) { return }
    if ($fi.Length -gt $shared.MaxBytes) { return }
    if ($p.StartsWith($rootLong, [System.StringComparison]::OrdinalIgnoreCase)) { return }
    if ($qLong -and $p.StartsWith($qLong, [System.StringComparison]::OrdinalIgnoreCase)) { return }
    $stamp = $fi.LastWriteTimeUtc.Ticks
    if ($seen.ContainsKey($p) -and $seen[$p] -eq $stamp) { return }
    $seen[$p] = $stamp
    try {
      $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
      if ($shared.Hashes.ContainsKey($h)) {
        $id = [guid]::NewGuid().ToString('N')
        $dest = Join-Path $shared.Quarantine ($id + '.q')
        Move-Item -LiteralPath $p -Destination $dest -Force -ErrorAction Stop
        @{ id = $id; original = $p; threat = $shared.Hashes[$h]; date = (Get-Date).ToString('s') } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $shared.Quarantine ($id + '.json'))
        $q.Enqueue(@{ Kind='Quarantined'; Path=$p; Severity='critical'; Threat=$shared.Hashes[$h]; Detail='arquivo novo com hash conhecido'; RT=$true })
        return
      }

      $ext = ''
      try { $ext = [System.IO.Path]::GetExtension($fi.Name).ToLower() } catch {}
      $head = ''
      $entropy = 0
      $sigStatus = ''
      if ($ext -match '^\.(ps1|vbs|vbe|bat|cmd|js|jse|wsf|hta|py|sh|psm1|psd1)$' -and $fi.Length -lt 2MB) { $head = Read-HeadRT $p 65536 }
      if ($ext -match '^\.(exe|dll|scr|sys|ocx)$' -and $fi.Length -gt 8192) {
        $entropy = Get-EntropyRT $p 32768
        if ($entropy -ge 7.2) { $sigStatus = Get-SigStatus $p }
      }

      $v = Get-YsyVerdict -Path $p -Name $fi.Name -Length $fi.Length -Head $head -Entropy $entropy -SignatureStatus $sigStatus
      if ($v.Severity -ne 'safe') {
        $q.Enqueue(@{ Kind='Finding'; Path=$p; Severity=$v.Severity; Threat=$v.Label; Detail=('score {0} — {1}' -f $v.Score, $v.Reasons); RT=$true })
      }
    } catch {}
  }

  # watcher em C#: eventos em thread do pool (sem message pump) e caminho longo
  # normalizado - o binding do PowerShell sobre o FileSystemWatcher perde eventos.
  $mw = $null
  try {
    Add-Type -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public static class YsyPath {
  [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
  private static extern uint GetLongPathName(string shortPath, StringBuilder longPath, uint size);

  public static string Long(string p) {
    try {
      var sb = new StringBuilder(1024);
      uint n = GetLongPathName(p, sb, (uint)sb.Capacity);
      if (n > 0 && n < sb.Capacity) return sb.ToString();
    } catch { }
    return p;
  }
}

public sealed class YsyMultiWatcher : IDisposable {
  private readonly ConcurrentQueue<string> _q = new ConcurrentQueue<string>();
  private readonly List<FileSystemWatcher> _ws = new List<FileSystemWatcher>();

  public YsyMultiWatcher(IEnumerable<string> dirs) {
    foreach (var d in dirs) {
      try {
        if (!Directory.Exists(d)) continue;
        var w = new FileSystemWatcher(YsyPath.Long(d));
        w.IncludeSubdirectories = true;
        w.InternalBufferSize = 65536;
        w.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.DirectoryName;
        w.Created += OnEvent;
        w.Changed += OnEvent;
        w.Renamed += OnRenamed;
        w.EnableRaisingEvents = true;
        _ws.Add(w);
      } catch { }
    }
  }
  private void OnEvent(object s, FileSystemEventArgs e) { _q.Enqueue(e.FullPath); }
  private void OnRenamed(object s, RenamedEventArgs e) { _q.Enqueue(e.FullPath); }
  public int Count { get { return _ws.Count; } }
  public string TryDequeue() { string p; return _q.TryDequeue(out p) ? p : null; }
  public void Dispose() { foreach (var w in _ws) { try { w.EnableRaisingEvents = false; w.Dispose(); } catch { } } _ws.Clear(); }
}
'@
  } catch {}
  try { $mw = [YsyMultiWatcher]::new([string[]]$shared.Dirs) } catch { $mw = $null }
  $qLong = [YsyPath]::Long([string]$shared.Quarantine)
  $rootLong = [YsyPath]::Long([string]$shared.Root)
  if ($mw) { $q.Enqueue(@{ Kind='Log'; Text=('rt: {0} watcher(s) ativos' -f $mw.Count) }) }
  else { $q.Enqueue(@{ Kind='Log'; Text='rt: watcher indisponível, caindo na varredura curta' }) }

  # baseline de persistência: o que já existia não é notícia; o que aparece depois é
  function Get-PersistSnapshot {
    $snap = @{}
    foreach ($hive in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
                        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
                        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce')) {
      $k = Get-ItemProperty $hive -ErrorAction SilentlyContinue
      if ($k) { foreach ($p in $k.PSObject.Properties) { if ($p.Name -notmatch '^PS') { $snap[$hive + '|' + $p.Name] = [string]$p.Value } } }
    }
    try { foreach ($t in (Get-ScheduledTask -ErrorAction SilentlyContinue)) { $snap['task|' + $t.TaskPath + $t.TaskName] = 'scheduled' } } catch {}
    return $snap
  }

  $persist = Get-PersistSnapshot
  $lastProc = Get-Date
  $lastPersist = Get-Date
  $procCache = @{}

  $curto = (Get-Date).AddSeconds(-2)
  while ($shared.RT) {
    $evento = $false
    if ($mw) {
      $p = $mw.TryDequeue()
      while ($p) { $evento = $true; Test-NewFile $p; $p = $mw.TryDequeue() }
    } else {
      # sem watcher: varredura curta de 1 s como reserva
      foreach ($d in $shared.Dirs) {
        if (-not (Test-Path $d)) { continue }
        try {
          foreach ($f in (Get-ChildItem $d -File -Recurse -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt $curto })) {
            $evento = $true
            Test-NewFile $f.FullName
          }
        } catch {}
      }
      $curto = (Get-Date).AddSeconds(-2)
    }

    $now = Get-Date

    # todos os processos passam por hash; os sem assinatura passam pelo veredito
    if (($now - $lastProc).TotalSeconds -ge 20) {
      $lastProc = $now
      $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path })
      foreach ($proc in $procs) {
        try {
          $pp = $proc.Path
          $key = $pp
          if ($procCache.ContainsKey($key)) { continue }
          $procCache[$key] = $true
          $ph = (Get-FileHash -LiteralPath $pp -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower()
          if ($shared.Hashes.ContainsKey($ph)) {
            $q.Enqueue(@{ Kind='Finding'; Path=$pp; Severity='critical'; Threat=([string]$shared.Hashes[$ph]); Detail='processo em execução com hash conhecido'; RT=$true })
            continue
          }
          $ext = ''
          try { $ext = [System.IO.Path]::GetExtension($pp).ToLower() } catch {}
          $sigStatus = ''
          if ($ext -match '^\.(exe|dll|sys|scr|ocx)$') { $sigStatus = Get-SigStatus $pp }
          $v = Get-YsyVerdict -Path $pp -Name $proc.Name -Kind 'process' -SignatureStatus $sigStatus
          if ($v.Severity -in @('high', 'critical')) {
            $q.Enqueue(@{ Kind='Finding'; Path=$pp; Severity=$v.Severity; Threat=$v.Label; Detail=('processo suspeito · score {0} — {1}' -f $v.Score, $v.Reasons); RT=$true })
          }
        } catch {}
      }
      if ($procCache.Count -gt 4000) { $procCache.Clear() }
    }

    # item novo de inicialização ou tarefa agendada nova
    if (($now - $lastPersist).TotalSeconds -ge 30) {
      $lastPersist = $now
      $snap = Get-PersistSnapshot
      foreach ($k in $snap.Keys) {
        if (-not $persist.ContainsKey($k)) {
          $part = $k -split '\|', 2
          $q.Enqueue(@{ Kind='Finding'; Path=$part[1]; Severity='medium'; Threat='Persistência.Nova'; Detail=('novo item de inicialização em {0}' -f $part[0]); RT=$true })
        }
      }
      $persist = $snap
    }

    if (-not $evento) { Start-Sleep -Milliseconds 150 }
    if ($seen.Count -gt 20000) { $seen.Clear() }
  }

  if ($mw) { try { $mw.Dispose() } catch {} }
  $q.Enqueue(@{ Kind='RTStopped' })
}
function Start-YsyRealtime {
  if ($script:RTPS) { return }
  $sig = Get-Content (Join-Path $script:AppRoot 'signatures.json') -Raw | ConvertFrom-Json
  $hashes = @{}
  foreach ($p in $sig.known_hashes.PSObject.Properties) { $hashes[$p.Name.ToLower()] = $p.Value }
  $u = $env:USERPROFILE
  $maxMB = 200
  try { if ($sig.max_file_mb) { $maxMB = [int]$sig.max_file_mb } } catch {}
  $script:RTShared = @{
    RT = $true; Queue = $script:UiQueue; Quarantine = $script:QuarantineDir; Root = $script:AppRoot
    Dirs = @("$u\Desktop", "$u\Downloads", $env:TEMP,
             "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
             "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")
    Hashes = $hashes
    MaxBytes = ([int64]$maxMB * 1MB)
  }
  $script:RTPS = [powershell]::Create()
  $script:RTPS.AddScript($script:RTWorker).AddArgument($script:RTShared) | Out-Null
  $script:RTPS.BeginInvoke() | Out-Null
  Write-YsyLog 'proteção em tempo real ativada'
}
function Stop-YsyRealtime {
  if ($script:RTShared) { $script:RTShared.RT = $false }
  if ($script:RTPS) { try { $script:RTPS.Stop() } catch {}; $script:RTPS = $null }
  Write-YsyLog 'proteção em tempo real desativada'
}
$refs.ChkRealtime.Add_Checked({
  Start-YsyRealtime
  try { $script:Config.protect_running = $true; Save-Config } catch {}
})
$refs.ChkRealtime.Add_Unchecked({
  Stop-YsyRealtime
  try { $script:Config.protect_running = $false; Save-Config } catch {}
})

# ------------------------------------------------------------------ agendamento
if (Get-ScheduledTask -TaskName 'Ysy.Security Daily Scan' -ErrorAction SilentlyContinue) { $refs.ChkSchedule.IsChecked = $true }
$refs.ChkSchedule.Add_Checked({
  $scanScript = Join-Path $script:AppRoot 'Ysy.Scan.ps1'
  $action  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}"' -f $scanScript)
  $trigger = New-ScheduledTaskTrigger -Daily -At '12:00'
  Register-ScheduledTask -TaskName 'Ysy.Security Daily Scan' -Action $action -Trigger $trigger -Force | Out-Null
  Write-YsyLog 'verificação diária agendada para 12:00'
})
$refs.ChkSchedule.Add_Unchecked({
  Unregister-ScheduledTask -TaskName 'Ysy.Security Daily Scan' -Confirm:$false -ErrorAction SilentlyContinue
  Write-YsyLog 'agendamento diário removido'
})

# ------------------------------------------------------------------ quarentena
function Update-QuarantineList {
  $refs.QuarList.Items.Clear()
  $script:QuarantineIndex = @()
  $items = Get-ChildItem $script:QuarantineDir -Filter '*.json' -ErrorAction SilentlyContinue | ForEach-Object { Get-Content $_.FullName -Raw | ConvertFrom-Json } | Sort-Object date -Descending
  foreach ($it in $items) {
    $script:QuarantineIndex += $it
    $qi = New-Object System.Windows.Controls.ListBoxItem
    $qi.Content = ('{0}  ·  {1}  ·  {2}' -f $it.date, $it.threat, $it.original)
    Add-AnimatedItem $refs.QuarList $qi
  }
  $refs.StatQuarantine.Text = [string]$script:QuarantineIndex.Count
}
$refs.BtnRestore.Add_Click({
  $i = $refs.QuarList.SelectedIndex
  if ($i -lt 0 -or $i -ge $script:QuarantineIndex.Count) { return }
  if (-not (Confirm-QuarantineAction)) { return }
  $it = $script:QuarantineIndex[$i]
  $qfile = Join-Path $script:QuarantineDir ($it.id + '.q')
  $meta  = Join-Path $script:QuarantineDir ($it.id + '.json')
  if (Test-Path $qfile) {
    $target = $it.original
    if (Test-Path $target) { $target = $target + '.restored' }
    Move-Item -LiteralPath $qfile -Destination $target -Force
    Remove-Item -LiteralPath $meta -Force -ErrorAction SilentlyContinue
    Write-YsyLog ('restaurado: ' + $it.original)
    Update-QuarantineList
  }
})
$refs.BtnDelete.Add_Click({
  $i = $refs.QuarList.SelectedIndex
  if ($i -lt 0 -or $i -ge $script:QuarantineIndex.Count) { return }
  if (-not (Confirm-QuarantineAction)) { return }
  $it = $script:QuarantineIndex[$i]
  Remove-Item (Join-Path $script:QuarantineDir ($it.id + '.q')) -Force -ErrorAction SilentlyContinue
  Remove-Item (Join-Path $script:QuarantineDir ($it.id + '.json')) -Force -ErrorAction SilentlyContinue
  Write-YsyLog ('quarentena excluída: ' + $it.original)
  Update-QuarantineList
})

# ------------------------------------------------------------------ defender
$refs.DefenderText.Text = $script:DefenderLine

# ------------------------------------------------------------------ páginas extras
function Update-ProcessPage {
  $refs.ProcList.Items.Clear()
  $suspiciousRx = '\\AppData\\Local\\Temp\\|\\Downloads\\|\\Windows\\Temp\\'
  $warn = [System.Windows.Media.Brush]([System.Windows.Media.BrushConverter]::new().ConvertFromString('#FF6B6B'))
  Get-Process | Where-Object { $_.Path } | Sort-Object Name | ForEach-Object {
    $proc = $_
    $flag = $proc.Path -match $suspiciousRx
    $mark = if ($flag) { '   ⚠' } else { '' }
    $item = New-Object System.Windows.Controls.ListBoxItem
    $item.Content = ('{0,-22} pid {1,-6} {2}{3}' -f $proc.Name, $proc.Id, $proc.Path, $mark)
    $item.Tag = $proc.Id
    if ($flag) { $item.Foreground = $warn }
    Add-AnimatedItem $refs.ProcList $item
  }
}

function Update-StartupPage {
  $refs.StartupList.Items.Clear()
  $warn = [System.Windows.Media.Brush]([System.Windows.Media.BrushConverter]::new().ConvertFromString('#FF6B6B'))
  $suspRx = '-enc\b|-EncodedCommand|FromBase64String|Invoke-Expression|\bIEX\b|DownloadString|DownloadFile|\\Temp\\|\\Downloads\\|hidden'
  $entries = @()
  foreach ($key in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run','HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                     'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run','HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
                     'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run')) {
    if (-not (Test-Path $key)) { continue }
    $props = Get-ItemProperty $key -ErrorAction SilentlyContinue
    if (-not $props) { continue }
    foreach ($p in $props.PSObject.Properties) {
      if ($p.Name -match '^PS') { continue }
      $entries += [pscustomobject]@{ Type = 'Registry'; Key = $key; Name = $p.Name; Value = [string]$p.Value }
    }
  }
  foreach ($dir in @("$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup", "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup")) {
    if (Test-Path $dir) { Get-ChildItem $dir -File -ErrorAction SilentlyContinue | ForEach-Object { $entries += [pscustomobject]@{ Type = 'File'; Key = $dir; Name = $_.Name; Value = $_.FullName } } }
  }
  foreach ($e in $entries) {
    $flag = $e.Value -match $suspRx
    $mark = if ($flag) { '   ⚠ suspeito' } else { '' }
    $item = New-Object System.Windows.Controls.ListBoxItem
    $item.Content = ('{0}  →  {1}{2}' -f $e.Name, $e.Value, $mark)
    if ($flag) { $item.Foreground = $warn }
    $item.Tag = $e
    Add-AnimatedItem $refs.StartupList $item
  }
}

function Update-NetworkPage {
  $refs.NetList.Items.Clear()
  Get-NetTCPConnection -ErrorAction SilentlyContinue |
    Where-Object { $_.State -ne 'Bound' -and $_.RemoteAddress -notin @('0.0.0.0','::','127.0.0.1','::1') } |
    Sort-Object State, RemoteAddress | ForEach-Object {
      $c = $_
      $pname = '?'
      try { $pname = (Get-Process -Id $c.OwningProcess -ErrorAction Stop).Name } catch {}
      $ni = New-Object System.Windows.Controls.ListBoxItem
      $ni.Content = ('{0,-18} {1,-6} {2,-16}:{3,-6} → {4}:{5,-6} [{6}]' -f $pname, $c.OwningProcess, $c.LocalAddress, $c.LocalPort, $c.RemoteAddress, $c.RemotePort, $c.State)
      Add-AnimatedItem $refs.NetList $ni
    }
}

function Get-CleanupTargets {
  return @(
    [pscustomobject]@{ Name = 'Temp do usuário';    Path = $env:TEMP },
    [pscustomobject]@{ Name = 'Temp do Windows';    Path = "$env:WINDIR\Temp" },
    [pscustomobject]@{ Name = 'Cache do Edge';      Path = "$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\Cache" },
    [pscustomobject]@{ Name = 'Cache do Brave';     Path = "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\User Data\Default\Cache" },
    [pscustomobject]@{ Name = 'Prefetch';           Path = "$env:WINDIR\Prefetch" },
    [pscustomobject]@{ Name = 'Pacotes temporários'; Path = "$env:LOCALAPPDATA\Temp" }
  ) | Where-Object { Test-Path $_.Path }
}
$script:CleanupIndex = @()
function Update-CleanupPage {
  $refs.CleanupList.Items.Clear()
  $script:CleanupIndex = @()
  $total = 0
  foreach ($t in (Get-CleanupTargets)) {
    $sum = (Get-ChildItem $t.Path -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
    if (-not $sum) { $sum = 0 }
    $total += $sum
    $script:CleanupIndex += $t
    $ci = New-Object System.Windows.Controls.ListBoxItem
    $ci.Content = ('{0,-22} {1,10}   {2}' -f $t.Name, ('{0:N1} MB' -f ($sum / 1MB)), $t.Path)
    Add-AnimatedItem $refs.CleanupList $ci
  }
  $refs.CleanupTotal.Text = 'Total: {0:N2} GB' -f ($total / 1GB)
}
$refs.BtnRefreshCleanup.Add_Click({ Update-CleanupPage })
$refs.BtnCleanup.Add_Click({
  $idx = @($refs.CleanupList.SelectedIndices)
  if ($idx.Count -eq 0) { [void][System.Windows.MessageBox]::Show('Selecione pelo menos um item na lista.', 'Ysy.security'); return }
  $paths = @()
  foreach ($i in $idx) { $paths += $script:CleanupIndex[$i].Path }
  $res = [System.Windows.MessageBox]::Show(("Apagar os arquivos temporários de:`n`n" + ($paths -join "`n") + "`n`nIsso não pode ser desfeito."), 'Ysy.security - confirmar', 'YesNo', 'Warning')
  if ($res -ne 'Yes') { return }
  foreach ($p in $paths) {
    Get-ChildItem $p -Recurse -Force -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
  }
  Write-YsyLog ('limpeza executada: ' + ($paths -join '; '))
  Update-CleanupPage
})

$refs.BtnRefreshProcesses.Add_Click({ Update-ProcessPage })
$refs.BtnKillProcess.Add_Click({
  $sel = $refs.ProcList.SelectedItem
  if (-not $sel) { [void][System.Windows.MessageBox]::Show('Selecione um processo na lista.', 'Ysy.security'); return }
  $targetPid = [int]$sel.Tag
  $res = [System.Windows.MessageBox]::Show("Encerrar o processo PID $targetPid?", 'Ysy.security', 'YesNo', 'Warning')
  if ($res -ne 'Yes') { return }
  try { Stop-Process -Id $targetPid -Force -ErrorAction Stop; Write-YsyLog "processo encerrado: $targetPid" }
  catch { Write-YsyLog "falha ao encerrar processo: $targetPid" }
  Update-ProcessPage
})
$refs.BtnRefreshStartup.Add_Click({ Update-StartupPage })
$refs.BtnRemoveStartup.Add_Click({
  $sel = $refs.StartupList.SelectedItem
  if (-not $sel) { [void][System.Windows.MessageBox]::Show('Selecione uma entrada na lista.', 'Ysy.security'); return }
  $e = $sel.Tag
  $res = [System.Windows.MessageBox]::Show(("Remover esta entrada de inicialização?`n`n" + $e.Name + "  →  " + $e.Value), 'Ysy.security', 'YesNo', 'Warning')
  if ($res -ne 'Yes') { return }
  if ($e.Type -eq 'Registry') {
    try {
      Remove-ItemProperty -Path $e.Key -Name $e.Name -ErrorAction Stop
      Write-YsyLog ('inicialização removida do registro: {0}\{1} = {2}' -f $e.Key, $e.Name, $e.Value)
    } catch { Write-YsyLog ('falha ao remover do registro: ' + $e.Name) }
  } else {
    try {
      $id = [guid]::NewGuid().ToString('N')
      $dest = Join-Path $script:QuarantineDir ($id + '.q')
      Move-Item -LiteralPath $e.Value -Destination $dest -Force -ErrorAction Stop
      @{ id = $id; original = $e.Value; threat = 'Item de inicialização removido'; date = (Get-Date).ToString('s') } | ConvertTo-Json | Set-Content -Encoding UTF8 (Join-Path $script:QuarantineDir ($id + '.json'))
      Write-YsyLog ('inicialização movida para quarentena: ' + $e.Value)
      Update-QuarantineList
    } catch { Write-YsyLog ('falha ao remover arquivo de inicialização: ' + $e.Value) }
  }
  Update-StartupPage
})
$refs.BtnRefreshNetwork.Add_Click({ Update-NetworkPage })

# ------------------------------------------------------------------ ajustes
function Update-FolderList {
  $refs.FolderList.Items.Clear()
  foreach ($f in $script:Config.extra_folders) { [void]$refs.FolderList.Items.Add($f) }
}
$refs.BtnAddFolder.Add_Click({
  Add-Type -AssemblyName System.Windows.Forms
  $dlg = New-Object System.Windows.Forms.FolderBrowserDialog
  $dlg.Description = 'Escolha uma pasta para verificar'
  if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
    $script:Config.extra_folders = @($script:Config.extra_folders) + $dlg.SelectedPath
    Save-Config
    Update-FolderList
  }
})
$refs.BtnRemoveFolder.Add_Click({
  $i = $refs.FolderList.SelectedIndex
  if ($i -lt 0) { return }
  $list = @($script:Config.extra_folders)
  $new = @()
  for ($j = 0; $j -lt $list.Count; $j++) { if ($j -ne $i) { $new += $list[$j] } }
  $script:Config.extra_folders = $new
  Save-Config
  Update-FolderList
})
$refs.BtnSavePassword.Add_Click({
  $pwd = $refs.PwdQuarantine.Password
  if (-not $pwd) {
    $script:Config.quarantine_password_sha256 = ''
    Save-Config
    Write-YsyLog 'senha da quarentena removida'
    return
  }
  $sha = [System.Security.Cryptography.SHA256]::Create()
  $digest = -join ($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($pwd)) | ForEach-Object { $_.ToString('x2') })
  $script:Config.quarantine_password_sha256 = $digest
  Save-Config
  $refs.PwdQuarantine.Password = ''
  Write-YsyLog 'senha da quarentena definida'
})
$refs.ChkParticles.Add_Checked({ New-Particles })
$refs.ChkParticles.Add_Unchecked({ foreach ($d in $script:ParticleDots) { [void]$refs.Fx.Children.Remove($d) }; $script:ParticleDots = @() })
if (-not $script:Config.particles) { $refs.ChkParticles.IsChecked = $false }

# ------------------------------------------------------------------ gráficos de sistema
$script:GraphW = 700
$script:GraphH = 300
$script:HistCpu  = @(0) * 60
$script:HistRam  = @(0) * 60
$script:HistDisk = @(0) * 60
$script:HistSeeded = $false
$script:CpuCounter = $null; $script:RamCounter = $null; $script:DiskCounter = $null
try { $script:CpuCounter  = New-Object System.Diagnostics.PerformanceCounter('Processor', '% Processor Time', '_Total') } catch {}
try { $script:RamCounter  = New-Object System.Diagnostics.PerformanceCounter('Memory', '% Committed Bytes In Use') } catch {}
try { $script:DiskCounter = New-Object System.Diagnostics.PerformanceCounter('PhysicalDisk', '% Idle Time', '_Total') } catch {}
function Redraw-Graphs {
  $w = $script:GraphW; $h = $script:GraphH
  foreach ($set in @(
      @{ Line = $refs.CpuLine;  Area = $refs.CpuArea;  Dot = $refs.CpuDot;  Hist = $script:HistCpu },
      @{ Line = $refs.RamLine;  Area = $refs.RamArea;  Dot = $refs.RamDot;  Hist = $script:HistRam },
      @{ Line = $refs.DiskLine; Area = $refs.DiskArea; Dot = $refs.DiskDot; Hist = $script:HistDisk })) {
    $pts = New-Object System.Windows.Media.PointCollection
    $area = New-Object System.Windows.Media.PointCollection
    [void]$area.Add([System.Windows.Point]::new(0, $h))
    $n = $set.Hist.Count
    for ($i = 0; $i -lt $n; $i++) {
      $x = [double]($i * ($w / ($n - 1)))
      $y = [double]($h - ($set.Hist[$i] / 100.0) * $h)
      $pt = [System.Windows.Point]::new($x, $y)
      [void]$pts.Add($pt)
      [void]$area.Add($pt)
    }
    [void]$area.Add([System.Windows.Point]::new($w, $h))
    $set.Line.Points = $pts
    $set.Area.Points = $area
    [System.Windows.Controls.Canvas]::SetLeft($set.Dot, ($w - 3))
    [System.Windows.Controls.Canvas]::SetTop($set.Dot, ([double]($h - ($set.Hist[$n-1] / 100.0) * $h)) - 2.5)
  }
}
$sysTimer = New-Object System.Windows.Threading.DispatcherTimer
$sysTimer.Interval = [TimeSpan]::FromSeconds(1)
$sysTimer.Add_Tick({
  $cpu = 0; $ram = 0; $disk = 0
  if ($script:CpuCounter)  { try { $cpu  = [math]::Min(100, [math]::Max(0, $script:CpuCounter.NextValue())) } catch {} }
  if ($script:RamCounter)  { try { $ram  = [math]::Min(100, [math]::Max(0, $script:RamCounter.NextValue())) } catch {} }
  if ($script:DiskCounter) { try { $disk = [math]::Min(100, [math]::Max(0, 100 - $script:DiskCounter.NextValue())) } catch {} }
  if (-not $script:HistSeeded) {
    $script:HistCpu = @($cpu) * 60
    $script:HistRam = @($ram) * 60
    $script:HistDisk = @($disk) * 60
    $script:HistSeeded = $true
  } else {
    $script:HistCpu  = @($script:HistCpu[1..59])  + $cpu
    $script:HistRam  = @($script:HistRam[1..59])  + $ram
    $script:HistDisk = @($script:HistDisk[1..59]) + $disk
  }
  $refs.CpuVal.Text  = 'CPU {0:N0}%' -f $cpu
  $refs.RamVal.Text  = 'RAM {0:N0}%' -f $ram
  $refs.DiskVal.Text = 'Disco {0:N0}%' -f $disk
  Redraw-Graphs
})
$sysTimer.Start()
foreach ($dot in @($refs.CpuDot, $refs.RamDot, $refs.DiskDot)) {
  $pulse = New-Object System.Windows.Media.Animation.DoubleAnimation 0.35, 1, ([TimeSpan]::FromSeconds(0.9))
  $pulse.AutoReverse = $true
  $pulse.RepeatBehavior = [System.Windows.Media.Animation.RepeatBehavior]::Forever
  $dot.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $pulse)
}

# cursor de detalhe no gráfico
$refs.GraphCanvas.Add_MouseMove({
  param($s, $e)
  $x = $e.GetPosition($refs.GraphCanvas).X
  $i = [math]::Min(59, [math]::Max(0, [math]::Floor($x / (700 / 59))))
  $refs.GraphCursor.Visibility = 'Visible'
  $refs.GraphCursor.X1 = $x
  $refs.GraphCursor.X2 = $x
  $refs.GraphHover.Visibility = 'Visible'
  $refs.GraphHover.Text = 'CPU {0:N0}% · RAM {1:N0}% · Disco {2:N0}%' -f $script:HistCpu[$i], $script:HistRam[$i], $script:HistDisk[$i]
  [System.Windows.Controls.Canvas]::SetLeft($refs.GraphHover, [math]::Min(520, $x + 8))
  [System.Windows.Controls.Canvas]::SetTop($refs.GraphHover, 6)
})
$refs.GraphCanvas.Add_MouseLeave({
  $refs.GraphCursor.Visibility = 'Collapsed'
  $refs.GraphHover.Visibility = 'Collapsed'
})
Update-FolderList

# ------------------------------------------------------------------ fila de UI
$script:ScanStarted    = $null
$script:ToastBudget    = 6
$script:ToastSkipped   = 0
$script:ScanMaxSeverity = 'safe'

function Pulse-Text($el) {
  if (-not $el) { return }
  $a = New-Object System.Windows.Media.Animation.DoubleAnimation 0.35, 1, ([TimeSpan]::FromSeconds(0.35))
  $e = New-Object System.Windows.Media.Animation.CubicEase
  $e.EasingMode = 'EaseOut'
  $a.EasingFunction = $e
  $el.BeginAnimation([System.Windows.UIElement]::OpacityProperty, $a)
}

# manda um aviso para o canto inferior direito, respeitando o orçamento
function Send-ThreatNotification([string]$sev, [string]$label, [string]$path, [string]$detail) {
  if (-not $sev) { $sev = 'medium' }
  if ($script:SevRank[$sev] -lt 2) { return }
  if ($script:ToastBudget -le 0) { $script:ToastSkipped++; return }
  $script:ToastBudget--

  $leaf = ''
  try { $leaf = Split-Path -Leaf $path } catch { $leaf = $path }
  if (-not $leaf) { $leaf = $path }

  $name = if ($label) { $label } else { 'ameaça' }
  # o cartão tem duas linhas de detalhe: o resto do raciocínio fica no histórico
  if ($detail -and $detail.Length -gt 104) {
    $detail = $detail.Substring(0, 101).TrimEnd(' ', ',', '-', [char]0x00B7) + '...'
  }
  $line = if ($detail) { '{0} — {1}' -f $name, $detail } else { $name }
  try {
    Show-YsyNotification -Severity $sev -Target $leaf -Detail $line -Seconds 9
  } catch {
    Write-YsyLog ('falha ao exibir notificação: ' + $_.Exception.Message)
  }
}

function Update-YsyUI {
  Update-DefenderLine
  $msg = $null
  while ($script:UiQueue.TryDequeue([ref]$msg)) {
    switch ($msg.Kind) {
      'Progress' {
        $rate = 0
        if ($script:ScanStarted -and $msg.Count -gt 0) {
          $elapsed = ([DateTime]::UtcNow - $script:ScanStarted).TotalSeconds
          if ($elapsed -gt 0.8) { $rate = [int][math]::Round($msg.Count / $elapsed) }
        }
        $refs.ScanFile.Text = '{0}  ·  {1}/{2}  ·  {3}/s' -f $msg.File, $msg.Count, $msg.Total, $rate
        $script:FilesScanned = $msg.Count
        if ($msg.Total -gt 0) { $refs.ScanPct.Text = '{0}%' -f [math]::Min(100, [math]::Floor(100 * $msg.Count / $msg.Total)) }
        if ($refs.StatFiles.Text -ne [string]$msg.Count) {
          $refs.StatFiles.Text = [string]$msg.Count
          Pulse-Text $refs.StatFiles
        }
      }
      'Finding' {
        $sev = if ($msg.Severity) { [string]$msg.Severity } else { 'medium' }
        $script:Threats++
        $refs.StatThreats.Text = [string]$script:Threats
        Pulse-Text $refs.StatThreats
        $refs.StatusSub.Text = '{0} · {1}' -f $msg.Threat, (Split-Path $msg.Path -Leaf)
        Write-YsyLog ('ameaça encontrada: {0}  [{1}]  sev={2}' -f $msg.Path, $msg.Threat, $sev)
        if ($msg.Detail) { Write-YsyLog ('  detalhe: ' + $msg.Detail) }
        if ($script:SevRank[$sev] -gt $script:SevRank[$script:ScanMaxSeverity]) { $script:ScanMaxSeverity = $sev }
        Send-ThreatNotification $sev $msg.Threat $msg.Path $msg.Detail
      }
      'Quarantined' {
        $sev = if ($msg.Severity) { [string]$msg.Severity } else { 'critical' }
        $script:Threats++
        $refs.StatThreats.Text = [string]$script:Threats
        Pulse-Text $refs.StatThreats
        $refs.StatusSub.Text = 'ameaça em quarentena: ' + $msg.Threat
        Write-YsyLog ('quarentenado: {0}  [{1}]' -f $msg.Path, $msg.Threat)
        if ($script:SevRank[$sev] -gt $script:SevRank[$script:ScanMaxSeverity]) { $script:ScanMaxSeverity = $sev }
        Update-QuarantineList

        if ($script:ToastBudget -gt 0) {
          $script:ToastBudget--
          $leaf = ''
          try { $leaf = Split-Path -Leaf $msg.Path } catch { $leaf = $msg.Path }
          try {
            Show-YsyNotification -Severity 'critical' -Target $leaf -Detail ('{0} — movido para a quarentena' -f $msg.Threat) -Seconds 11
          } catch {
            Write-YsyLog ('falha ao exibir notificação: ' + $_.Exception.Message)
          }
        } else {
          $script:ToastSkipped++
        }
      }
      'Done' {
        $script:ScanPS = $null
        $script:ScanShared = $null
        Stop-ScanVisuals
        $found = $script:Threats -gt 0
        $sev = if ($found) { $script:ScanMaxSeverity } else { 'safe' }
        $refs.StatusText.Text = if ($found) { 'Atenção' } else { 'Protegido' }
        Set-OrbIcon $found
        $refs.StatusSub.Text = ('verificação {0} concluída · {1} arquivos · {2} ameaças' -f $msg.Mode, $msg.Count, $msg.Threats)

        if ($found) {
          Show-Toast ('{0} ameaça(s) encontradas' -f $script:Threats) $sev
          Show-YsyNotification -Severity $sev -Target ('{0} ameaça(s) na verificação' -f $script:Threats) `
            -Detail ('{0} arquivos verificados · risco máximo: {1}' -f $msg.Count, $script:SevWord[$sev]) -Seconds 10
          if ($script:ToastSkipped -gt 0) {
            Show-YsyNotification -Severity 'low' -Target ('+{0} avisos não exibidos' -f $script:ToastSkipped) `
              -Detail 'consolidado para não cobrir a tela' -Seconds 6
          }
        } else {
          Show-Toast 'Nenhuma ameaça encontrada' 'safe'
          Show-YsyNotification -Severity 'safe' -Target 'Nenhuma ameaça encontrada' `
            -Detail ('{0} arquivos verificados · nada suspeito' -f $msg.Count) -Seconds 6
        }

        Write-YsyLog ('verificação concluída: {0} arquivos, {1} ameaças, risco máximo {2}' -f $msg.Count, $msg.Threats, $script:ScanMaxSeverity)
      }
      'Fatal' {
        Write-YsyLog ('ERRO: ' + $msg.Text)
        $refs.StatusSub.Text = $msg.Text
      }
      'Log' {
        $refs.LogBox.AppendText($msg.Text + "`r`n")
        $refs.LogBox.ScrollToEnd()
      }
      'RTStopped' { }
    }
  }
}
$timer = New-Object System.Windows.Threading.DispatcherTimer
$timer.Interval = [TimeSpan]::FromMilliseconds(120)
$timer.Add_Tick({ Update-YsyUI })
$timer.Start()

$window.Add_Closed({
  if ($script:ScanShared) { $script:ScanShared.Stop = $true }
  if ($script:RTShared) { $script:RTShared.RT = $false }
  Stop-YsyWatchdog
})

$window.Add_Loaded({ Start-Boot })

Write-YsyLog 'Ysy.security iniciado'
[void]$window.ShowDialog()
