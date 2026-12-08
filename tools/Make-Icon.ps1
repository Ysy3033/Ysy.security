# Gera o icone do Ysy.security (ysy.ico multi-resolucao)
Add-Type -AssemblyName System.Drawing

$OutPath = 'J:\Ysy.security\ysy.ico'
$Sizes   = 256,64,48,32,16

function New-RoundedRect([single]$x, [single]$y, [single]$w, [single]$h, [single]$r) {
  $p = New-Object System.Drawing.Drawing2D.GraphicsPath
  $d = $r * 2
  $p.AddArc($x, $y, $d, $d, 180, 90)
  $p.AddArc($x + $w - $d, $y, $d, $d, 270, 90)
  $p.AddArc($x + $w - $d, $y + $h - $d, $d, $d, 0, 90)
  $p.AddArc($x, $y + $h - $d, $d, $d, 90, 90)
  $p.CloseFigure()
  return $p
}

$frames = @()
foreach ($s in $Sizes) {
  $bmp = New-Object System.Drawing.Bitmap($s, $s, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
  $g.Clear([System.Drawing.Color]::Transparent)

  # fundo arredondado
  $pad = [math]::Max([single]1, [single]($s * 0.04))
  $rr = New-RoundedRect $pad $pad ($s - 2*$pad) ($s - 2*$pad) ([single]([math]::Max(2, $s * 0.22)))
  $bg = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.Point(0,0)), (New-Object System.Drawing.Point($s,$s)),
        [System.Drawing.Color]::FromArgb(255,8,8,10), [System.Drawing.Color]::FromArgb(255,0,0,0))
  $g.FillPath($bg, $rr)

  # escudo
  $w = [single]($s * 0.56); $x = [single](($s - $w) / 2); $y = [single]($s * 0.20); $h = [single]($s * 0.60)
  $xC = $x + $w / 2; $yM = $y + $h * 0.42; $yB = $y + $h
  $pts = [System.Drawing.PointF[]]@(
    (New-Object System.Drawing.PointF([single]$x, [single]$y)),
    (New-Object System.Drawing.PointF([single]($x + $w), [single]$y)),
    (New-Object System.Drawing.PointF([single]($x + $w), [single]$yM)),
    (New-Object System.Drawing.PointF([single]($x + $w * 0.94), [single]($yB - $h * 0.12))),
    (New-Object System.Drawing.PointF([single]($xC + $w * 0.10), [single]($yB - $h * 0.03))),
    (New-Object System.Drawing.PointF([single]$xC, [single]$yB)),
    (New-Object System.Drawing.PointF([single]($xC - $w * 0.10), [single]($yB - $h * 0.03))),
    (New-Object System.Drawing.PointF([single]($x + $w * 0.06), [single]($yB - $h * 0.12))),
    (New-Object System.Drawing.PointF([single]$x, [single]$yM))
  )
  $sp = New-Object System.Drawing.Drawing2D.GraphicsPath
  $sp.AddPolygon($pts)
  $fill = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
        (New-Object System.Drawing.Point([int]($s*0.2), [int]($s*0.2))), (New-Object System.Drawing.Point([int]($s*0.85), [int]($s*0.85))),
        [System.Drawing.Color]::FromArgb(255,238,241,245), [System.Drawing.Color]::FromArgb(255,105,110,120))
  $g.FillPath($fill, $sp)
  $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(255,40,42,48), ([single]([math]::Max(1, $s * 0.02))))
  $g.DrawPath($pen, $sp)

  # Y (ou ponto, em tamanhos pequenos)
  if ($s -ge 32) {
    $font = New-Object System.Drawing.Font('JetBrainsMono Nerd Font', [single]($s * 0.30), [System.Drawing.FontStyle]::Bold, [System.Drawing.GraphicsUnit]::Pixel)
    $fmt = New-Object System.Drawing.StringFormat
    $fmt.Alignment = [System.Drawing.StringAlignment]::Center
    $fmt.LineAlignment = [System.Drawing.StringAlignment]::Center
    $brush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255,5,5,8))
    $rectF = New-Object System.Drawing.RectangleF(0, [single]($s * 0.13), $s, [single]($s * 0.55))
    $g.DrawString('Y', $font, $brush, $rectF, $fmt)
  } else {
    $dot = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(255,5,5,8))
    $g.FillEllipse($dot, [single]($s/2 - $s*0.10), [single]($s*0.44), [single]($s*0.20), [single]($s*0.20))
  }

  $g.Dispose()
  $ms = New-Object System.IO.MemoryStream
  $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
  $frames += ,@{ Size = $s; Bytes = $ms.ToArray() }
  $ms.Dispose(); $bmp.Dispose()
}

# monta o container ICO
$fs = [IO.File]::Create($OutPath)
$bw = New-Object IO.BinaryWriter($fs)
$bw.Write([UInt16]0); $bw.Write([UInt16]1); $bw.Write([UInt16]$frames.Count)
$offset = 6 + 16 * $frames.Count
foreach ($f in $frames) {
  $v = if ($f.Size -ge 256) { 0 } else { $f.Size }
  $bw.Write([byte]$v); $bw.Write([byte]$v)
  $bw.Write([byte]0); $bw.Write([byte]0)
  $bw.Write([UInt16]1); $bw.Write([UInt16]32)
  $bw.Write([UInt32]$f.Bytes.Length)
  $bw.Write([UInt32]$offset)
  $offset += $f.Bytes.Length
}
foreach ($f in $frames) { $bw.Write($f.Bytes) }
$bw.Close(); $fs.Close()

Write-Output ('ico gerado: ' + $OutPath + ' (' + (Get-Item $OutPath).Length + ' bytes)')
$preview = ($frames | Where-Object { $_.Size -eq 256 } | Select-Object -First 1)
[IO.File]::WriteAllBytes('J:\Ysy.security\ysy-preview.png', $preview.Bytes)
