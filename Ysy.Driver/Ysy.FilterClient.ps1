# =========================================================
#  Ysy.security - cliente do minifiltro
#  Recebe os pedidos de execução do YsyFilter.sys, roda o
#  motor de veredito e responde permitir ('A') ou bloquear ('B').
# =========================================================
param(
  [string]$PortName = '\YsyScanPort',
  [string]$LogFile
)
$ErrorActionPreference = 'Stop'
if (-not $LogFile) { $LogFile = Join-Path $PSScriptRoot 'filter.log' }

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class YsyFlt {
  public const int ERROR_IO_PENDING = 997;

  [StructLayout(LayoutKind.Sequential)]
  public struct FILTER_MESSAGE_HEADER { public int ReplyLength; public ulong MessageId; }

  [StructLayout(LayoutKind.Sequential)]
  public struct FILTER_REPLY_HEADER { public int Status; public ulong MessageId; }

  [StructLayout(LayoutKind.Sequential)]
  public struct OVERLAPPED {
    public IntPtr Internal; public IntPtr InternalHigh;
    public int Offset; public int OffsetHigh; public IntPtr hEvent;
  }

  [DllImport("fltlib.dll", CharSet = CharSet.Unicode)]
  public static extern int FilterConnectCommunicationPort(string lpPortName, int dwOptions, IntPtr lpContext, short wSizeOfContext, IntPtr lpSecurityAttributes, out IntPtr hPort);

  [DllImport("fltlib.dll")]
  public static extern int FilterGetMessage(IntPtr hPort, IntPtr lpMessageBuffer, int dwMessageBufferSize, IntPtr lpOverlapped);

  [DllImport("fltlib.dll")]
  public static extern int FilterSendMessage(IntPtr hPort, IntPtr lpInBuffer, int dwInBufferSize, IntPtr lpOutBuffer, int dwOutBufferSize, out int lpBytesReturned);

  [DllImport("kernel32.dll")]
  public static extern IntPtr CreateEvent(IntPtr lpEventAttributes, bool bManualReset, bool bInitialState, string lpName);

  [DllImport("kernel32.dll")]
  public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

  [DllImport("kernel32.dll")]
  public static extern bool CloseHandle(IntPtr hObject);

  [DllImport("kernel32.dll")]
  public static extern bool GetOverlappedResult(IntPtr hFile, IntPtr lpOverlapped, out int lpNumberOfBytesTransferred, bool bWait);

  [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
  public static extern int QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, int ucchMax);

  public static string ToDosPath(string ntPath) {
    if (string.IsNullOrEmpty(ntPath)) return ntPath;
    for (char c = 'A'; c <= 'Z'; c++) {
      var sb = new StringBuilder(1024);
      string drive = c + ":";
      if (QueryDosDevice(drive, sb, sb.Capacity) != 0) {
        string dev = sb.ToString();
        if (dev.Length > 0 && ntPath.StartsWith(dev, StringComparison.OrdinalIgnoreCase)) {
          return drive + ntPath.Substring(dev.Length);
        }
      }
    }
    return ntPath;
  }
}

public sealed class YsyPort : IDisposable {
  private IntPtr _h;
  private IntPtr _ovBuf;
  private IntPtr _msgBuf;
  private IntPtr _hEvent;
  private int _msgSize;
  private int _maxPath;

  public YsyPort(string portName, int maxPath) {
    _maxPath = maxPath;
    int hr = YsyFlt.FilterConnectCommunicationPort(portName, 0, IntPtr.Zero, 0, IntPtr.Zero, out _h);
    if (hr != 0) throw new System.ComponentModel.Win32Exception(hr);
    _msgSize = Marshal.SizeOf(typeof(YsyFlt.FILTER_MESSAGE_HEADER)) + 8 + maxPath * 2;
    _msgBuf = Marshal.AllocHGlobal(_msgSize);
    _ovBuf = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(YsyFlt.OVERLAPPED)));
    _hEvent = YsyFlt.CreateEvent(IntPtr.Zero, true, false, null);
  }

  public bool Next(out string path, out int processId, out ulong messageId) {
    path = null; processId = 0; messageId = 0;
    var ov = new YsyFlt.OVERLAPPED();
    ov.hEvent = _hEvent;
    Marshal.StructureToPtr(ov, _ovBuf, false);

    int hr = YsyFlt.FilterGetMessage(_h, _msgBuf, _msgSize, _ovBuf);
    if (hr == YsyFlt.ERROR_IO_PENDING) {
      YsyFlt.WaitForSingleObject(_hEvent, 0xFFFFFFFF);
      int bytes;
      if (!YsyFlt.GetOverlappedResult(_h, _ovBuf, out bytes, false)) return false;
    } else if (hr != 0) {
      return false;
    }

    var hdr = (YsyFlt.FILTER_MESSAGE_HEADER)Marshal.PtrToStructure(_msgBuf, typeof(YsyFlt.FILTER_MESSAGE_HEADER));
    messageId = hdr.MessageId;
    int off = Marshal.SizeOf(typeof(YsyFlt.FILTER_MESSAGE_HEADER));
    processId = Marshal.ReadInt32(_msgBuf, off + 4);
    var sb = new StringBuilder();
    for (int i = 0; i < _maxPath; i++) {
      char c = (char)Marshal.ReadInt16(_msgBuf, off + 8 + i * 2);
      if (c == 0) break;
      sb.Append(c);
    }
    path = sb.ToString();
    return true;
  }

  public void Reply(ulong messageId, char verdict) {
    int hdr = Marshal.SizeOf(typeof(YsyFlt.FILTER_REPLY_HEADER));
    int payload = 8 + _maxPath * 2;
    IntPtr buf = Marshal.AllocHGlobal(hdr + payload);
    try {
      var rh = new YsyFlt.FILTER_REPLY_HEADER();
      rh.Status = 0;
      rh.MessageId = messageId;
      Marshal.StructureToPtr(rh, buf, false);
      Marshal.WriteInt16(buf, hdr, (short)1);
      Marshal.WriteInt16(buf, hdr + 2, (short)verdict);
      Marshal.WriteInt32(buf, hdr + 4, 0);
      for (int i = 0; i < _maxPath; i++) Marshal.WriteInt16(buf, hdr + 8 + i * 2, 0);
      int outBytes;
      YsyFlt.FilterSendMessage(_h, buf, hdr + payload, IntPtr.Zero, 0, out outBytes);
    } finally {
      Marshal.FreeHGlobal(buf);
    }
  }

  public void Dispose() {
    if (_msgBuf != IntPtr.Zero) { Marshal.FreeHGlobal(_msgBuf); _msgBuf = IntPtr.Zero; }
    if (_ovBuf != IntPtr.Zero) { Marshal.FreeHGlobal(_ovBuf); _ovBuf = IntPtr.Zero; }
    if (_hEvent != IntPtr.Zero) { YsyFlt.CloseHandle(_hEvent); _hEvent = IntPtr.Zero; }
    if (_h != IntPtr.Zero) { YsyFlt.CloseHandle(_h); _h = IntPtr.Zero; }
  }
}
'@

function Write-FilterLog([string]$text) {
  Add-Content -LiteralPath $LogFile -Value ('{0}  {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $text) -Encoding UTF8
}

$detect = Join-Path (Split-Path $PSScriptRoot -Parent) 'Ysy.Detect.ps1'
if (-not (Test-Path $detect)) { Write-FilterLog ('motor de veredito ausente: ' + $detect); exit 1 }
. $detect

$hashes = @{}
$sigPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'signatures.json'
try {
  $sig = Get-Content $sigPath -Raw | ConvertFrom-Json
  foreach ($p in $sig.known_hashes.PSObject.Properties) { $hashes[$p.Name.ToLower()] = $p.Value }
} catch {}

try { $port = [YsyPort]::new($PortName, 512) }
catch { Write-FilterLog ('porta indisponível: ' + $_.Exception.Message); exit 1 }

Write-FilterLog 'cliente conectado ao YsyFilter'

while ($true) {
  $path = $null
  $procId = 0
  $mid = [uint64]0
  if (-not $port.Next([ref]$path, [ref]$procId, [ref]$mid)) {
    Start-Sleep -Milliseconds 400
    continue
  }

  $dos = ''
  try { $dos = [YsyFlt]::ToDosPath($path) } catch { $dos = $path }
  $verdict = 'A'
  $why = 'permitido por padrão'
  try {
    if ($dos -match '^[A-Z]:\\Windows\\') {
      $why = 'pasta de sistema'
    } else {
      $h = ''
      try { $h = (Get-FileHash -LiteralPath $dos -Algorithm SHA256 -ErrorAction Stop).Hash.ToLower() } catch {}
      if ($h -and $hashes.ContainsKey($h)) {
        $verdict = 'B'
        $why = 'hash conhecido: ' + $hashes[$h]
      } else {
        $ext = ''
        try { $ext = [System.IO.Path]::GetExtension($dos).ToLower() } catch {}
        $sigStatus = ''
        if ($ext -match '^\.(exe|dll|scr|sys|ocx)$') {
          try { $sigStatus = [string](Get-AuthenticodeSignature -LiteralPath $dos -ErrorAction Stop).Status } catch {}
        }
        $v = Get-YsyVerdict -Path $dos -Name ([System.IO.Path]::GetFileName($dos)) -Kind 'process' -SignatureStatus $sigStatus
        if ($v.Severity -in @('high', 'critical')) {
          $verdict = 'B'
          $why = ('score {0} [{1}] {2}' -f $v.Score, $v.Label, $v.Reasons)
        } else {
          $why = ('score {0} [{1}]' -f $v.Score, $v.Severity)
        }
      }
    }
  } catch { $why = 'erro na avaliação: ' + $_.Exception.Message }

  $port.Reply($mid, [char]$verdict)
  Write-FilterLog ('{0}  pid {1}  {2}  {3}' -f $verdict, $procId, $dos, $why)
}
