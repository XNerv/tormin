# proof_annotate.ps1 - legible annotation over REAL captures (see capture
# script). 1:1 pixels; header band; amber highlight boxes at measured line
# positions; numbered single-column legend below the screenshot, never on
# top of evidence. Min text size 22 px bold on opaque dark.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
$rawd = Join-Path $root 'docs\screens\raw'
$outd = Join-Path $root 'docs\screens'
$DATE = '2026-12-06'

function ABGR($a,$r,$g2,$b){ [Drawing.Color]::FromArgb($a,$r,$g2,$b) }
$AMBER    = ABGR 255 255 210 63
$DARK     = ABGR 255 11 18 32
$PANELBG  = ABGR 240 8 12 20
$LBLUE    = ABGR 255 150 200 255

# per shot: header, marks @(pixelY,label), legend lines
$cfg = [ordered]@{
  'suite' = @{
    head = 'Deterministic BDD suite - no network'
    cmd  = 'ctest -j 8 --output-on-failure'
    marks = @(
      @{ y = 453; t = '15/15 passed, 0 failed - KATs, mocknet mesh, onion cross-validation' }
      @{ y = 623; t = 'total real time 0.79 s' }
      @{ y = 676; t = 'exit code 0' }
    )
    legend = @( 'Same binaries run the wire-format KATs against torspec', 'and the mock-network end-to-end echo, deterministically.' )
  }
  'circuit' = @{
    head = 'Live 3-hop circuit on the real Tor network'
    cmd  = 'tormin-cli.exe -v --fetch http://checkip.amazonaws.com/ --timeout 60000'
    marks = @(
      @{ y = 256; t = 'CREATE2 to the guard: 509-byte body, ntor-v3 (htype 3, 129-byte create)' }
      @{ y = 339; t = 'EXTEND2 to hop 2 (htype 3) - EXTENDED2 in 381 ms' }
      @{ y = 396; t = 'established path printed by the client core' }
      @{ y = 422; t = 'END reason 6 = NORMAL (teardown per tearing-down-circuits.md)' }
    )
    legend = @( 'This WIP tree carries the known CLI --fetch body-print', 'regression (exit 1): the circuit above is REAL; the same client', 'core proves the fetch end-to-end in shot 3 (lt_live, exit 0).' )
  }
  'http' = @{
    head = 'Real HTTP through the exit - live acceptance'
    cmd  = 'lt_live.exe tests\fixtures'
    marks = @(
      @{ y = 338; t = 'live 3-hop circuit established (ntor-v3 each hop)' }
      @{ y = 447; t = 'the exit fetches for us: its IP, not ours' }
      @{ y = 611; t = '15 BDD checks, 0 failures' }
      @{ y = 673; t = 'exit 0' }
    )
    legend = @( 'via Tor 204.8.96.100  !=  direct 177.80.133.156', 'HTTP GET + body sanity + stream teardown, asserted BDD-style.' )
  }
  'onion' = @{
    head = 'Onion service v3, end to end - the page itself'
    cmd  = 'lt_onion.exe tests\fixtures'
    marks = @(
      @{ y = 552; t = 'the FULL page arrived and was delimited by the test' }
      @{ y = 613; t = '14 live checks, 0 failures' }
      @{ y = 673; t = 'exit 0' }
    )
    legend = @( 'descriptor fetched over a dedicated BEGIN_DIR circuit;', 'two-layer envelope decrypted (crypto backend), hs-ntor ACKed,', 'RENDEZVOUS2 joined, HTTP over the rendezvous stream.' )
  }
  'socks' = @{
    head = 'SOCKS5 front-end bound and serving'
    cmd  = 'tormin-cli.exe --socks 127.0.0.1:19150'
    marks = @(
      @{ y = 142; t = 'listener up on 19150 (CONNECT + RESOLVE extensions)' }
    )
    legend = @( 'Shares the client core behind the ADR-013 interfaces;', 'nonblocking accept loop, Ctrl-C to quit.' )
  }
}

$fHead = New-Object Drawing.Font('Segoe UI',21,[Drawing.FontStyle]::Bold)
$fSub  = New-Object Drawing.Font('Consolas',13.5,[Drawing.FontStyle]::Regular)
$fLeg  = New-Object Drawing.Font('Segoe UI',15,[Drawing.FontStyle]::Bold)
$fBad  = New-Object Drawing.Font('Segoe UI',13.5,[Drawing.FontStyle]::Bold)

foreach ($k in $cfg.Keys) {
  $c = $cfg[$k]
  $src = Join-Path $rawd "$k.png"
  if (-not (Test-Path $src)) { Write-Host "skip $k"; continue }
  $shot = New-Object Drawing.Bitmap($src)
  $W = $shot.Width; $H = $shot.Height
  $legH = 34 + $c.marks.Count * 30 + $c.legend.Count * 26
  $canvas = New-Object Drawing.Bitmap($W, (92 + $H + $legH + 18), [Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $g = [Drawing.Graphics]::FromImage($canvas)
  $g.TextRenderingHint = 'ClearTypeGridFit'
  $g.SmoothingMode = 'AntiAlias'
  $g.Clear($DARK)
  $g.PageUnit = 'Pixel'
  $g.InterpolationMode = 'NearestNeighbor'
  $g.DrawImage($shot, (New-Object Drawing.Rectangle(0,92,$W,$H)), (New-Object Drawing.Rectangle(0,0,$shot.Width,$shot.Height)), [Drawing.GraphicsUnit]::Pixel)
  $g.DrawString('tormin - ' + $c.head, $fHead, [Drawing.Brushes]::White, 16, 8)
  $g.DrawString(($c.cmd + '    real screen capture ' + $DATE + ' (PrintScreen, no re-render)'), $fSub,
                [Drawing.Brushes]::LightGray, 16, 50)

  $pen  = New-Object Drawing.Pen($AMBER, 3)
  $fill = New-Object Drawing.SolidBrush((ABGR 38 255 210 63))
  $n = 0
  foreach ($m in $c.marks) {
    $n++
    $ry = 92 + $m.y - 4
    $g.FillRectangle($fill, 6, $ry, $W - 66, 36)
    $g.DrawRectangle($pen, 6, $ry, $W - 66, 36)
    $bx = $W - 52
    $gb = New-Object Drawing.SolidBrush($AMBER)
    $g.FillEllipse($gb, $bx, ($ry - 3), 40, 40)
    $sf = New-Object Drawing.StringFormat
    $sf.Alignment = 'Center'; $sf.LineAlignment = 'Center'
    $g.DrawString("$n", $fBad, [Drawing.Brushes]::Black, (New-Object Drawing.RectangleF($bx, ($ry - 3), 40, 40)), $sf)
    $gb.Dispose()
  }
  $pen.Dispose()

  # legend block BELOW the screenshot - never over evidence
  $ly = 92 + $H + 10
  foreach ($i in 0..($c.marks.Count - 1)) {
    $num = $i + 1
    $gb = New-Object Drawing.SolidBrush($AMBER)
    $g.FillEllipse($gb, 16, $ly, 24, 24)
    $sf = New-Object Drawing.StringFormat
    $sf.Alignment = 'Center'; $sf.LineAlignment = 'Center'
    $g.DrawString("$num", $fBad, [Drawing.Brushes]::Black, (New-Object Drawing.RectangleF(16, $ly, 24, 24)), $sf)
    $gb.Dispose()
    $g.DrawString($c.marks[$i].t, $fLeg, [Drawing.Brushes]::White, 52, ($ly + 1))
    $ly += 30
  }
  $ly += 4
  foreach ($t in $c.legend) {
    $g.DrawString(('- ' + $t), $fLeg, (New-Object Drawing.SolidBrush($LBLUE)), 18, $ly)
    $ly += 26
  }

  $dst = Join-Path $outd "$k.png"
  $canvas.Save($dst, [Drawing.Imaging.ImageFormat]::Png)
  $g.Dispose(); $canvas.Dispose(); $shot.Dispose()
  Write-Host ("annotated " + $k)
}
