# proof_capture.ps1 - REAL screen captures of live runs for the proof pack.
# Launches a visible console window per scenario (actual desktop process),
# waits for completion (flag file) or a timed observation window (servers),
# brings the window to the front and grabs its pixels with CopyFromScreen
# (the programmatic PrintScreen). No re-rendering: the PNG is what was on
# the screen. Annotations are a separate pass (proof_annotate.ps1).
param([string[]]$Keys = @())
$ErrorActionPreference = 'Stop'
$Keys = @($Keys | ForEach-Object { $_ -split ',' } | Where-Object { $_ })
Add-Type -AssemblyName System.Drawing
$root = Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $PSCommandPath))
$raw = Join-Path $root 'docs\screens\raw'
New-Item -ItemType Directory -Force $raw | Out-Null
$vs = 'C:\Program Files\Microsoft Visual Studio\2022\Community'
$ctest = Join-Path $vs 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\ctest.exe'

# DPI awareness so window rects and pixels match
Add-Type -AssemblyName System.Windows.Forms
if (-not ('Win32Dpi' -as [type])) {
  Add-Type -TypeDefinition @'
using System;using System.Runtime.InteropServices;using System.Text;
public static class Win32Dpi{
 [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
 [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
 [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h,out RECT r);
 [DllImport("user32.dll")] public static extern bool MoveWindow(IntPtr h,int x,int y,int w,int hh,bool repaint);
 [DllImport("user32.dll")] static extern bool EnumWindows(EnumProc cb,IntPtr l);
 [DllImport("user32.dll")] static extern int GetWindowText(IntPtr h,StringBuilder s,int n);
 [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
 public delegate bool EnumProc(IntPtr h,IntPtr l);
 public struct RECT{public int Left,Top,Right,Bottom;}
 public static IntPtr FindTitle(string exact){
  IntPtr hit=IntPtr.Zero;
  EnumWindows((h,l)=>{ if(hit==IntPtr.Zero && IsWindowVisible(h)){
    var sb=new StringBuilder(512); GetWindowText(h,sb,512);
    if(sb.ToString()==exact) hit=h; } return hit==IntPtr.Zero; },IntPtr.Zero);
  return hit; }
}
'@ -ErrorAction Stop
}
[Win32Dpi]::SetProcessDPIAware() | Out-Null

$shots = [ordered]@{
  'suite'    = @{ mode='wait';    wait=180; cmd="`"$ctest`" -j 8 --output-on-failure" }
  'circuit'  = @{ mode='wait';    wait=120; cmd="`"$root\build\tormin-cli.exe`" -v --fetch http://checkip.amazonaws.com/ --timeout 60000" }
  'http'     = @{ mode='wait';    wait=300; cmd="`"$root\build\lt_live.exe`" `"$root\tests\fixtures`"" }
  'onion'    = @{ mode='wait';    wait=420; cmd="`"$root\build\lt_onion.exe`" `"$root\tests\fixtures`"" }
  'socks'    = @{ mode='timed';   watch=60; cmd="`"$root\build\tormin-cli.exe`" --socks 127.0.0.1:19150" }
}
function Find-Window([string]$title) { return [Win32Dpi]::FindTitle($title) }

$selected = if ($Keys.Count) { $Keys } else { $shots.Keys }
foreach ($k in $selected) {
  $s = $shots[$k]
  $flag = Join-Path $env:TEMP "tormin_shot_$k.flag"
  Remove-Item $flag -Force -EA SilentlyContinue
  $title = "TORMIN_SHOT_$k"
  $body = @(
    '@echo off'
    'title ' + $title
    'color 0F'
    'mode con: cols=118 lines=42'
    "cd /d `"$root\build`""
    "set PATH=$root\third_party\bin;%PATH%"
    "call `"$vs\Common7\Tools\VsDevCmd.bat`" -arch=amd64 -no_logo"
    'echo $ ' + ($s.cmd -replace '"','')
    $s.cmd
    'echo.'
    'echo ===== exit %ERRORLEVEL% ====='
    if ($s.mode -eq 'wait') { 'echo done>"' + $flag + '"' }
    'pause'
  ) -join "`r`n"
  $bat = Join-Path $env:TEMP "tormin_shot_$k.cmd"
  Set-Content -Path $bat -Value $body -Encoding ASCII
  $p = Start-Process -FilePath $bat -PassThru
  Write-Host ("[$k] launched window, mode=$($s.mode)")
  if ($s.mode -eq 'wait') {
    $t0 = Get-Date
    while (-not (Test-Path $flag)) {
      if (((Get-Date) - $t0).TotalSeconds -gt $s.wait) { Write-Host "[$k] TIMEOUT"; break }
      Start-Sleep -Milliseconds 700
      if ($p.HasExited) { Start-Sleep 2; if (-not (Test-Path $flag)) { Write-Host "[$k] runner exited early"; break } }
    }
    Start-Sleep -Milliseconds 500
  } else {
    Start-Sleep -Seconds $s.watch
  }
  $h = Find-Window $title
  if ($h -eq [IntPtr]::Zero) { Write-Host "[$k] WINDOW NOT FOUND"; continue }
  # top-left placement, fixed geometry for the pack
  [Win32Dpi]::MoveWindow($h, 40, 40, 1280, 760, $true) | Out-Null
  [Win32Dpi]::SetForegroundWindow($h) | Out-Null
  Start-Sleep -Milliseconds 400
  $r = New-Object Win32Dpi+RECT
  [Win32Dpi]::GetWindowRect($h, [ref]$r) | Out-Null
  $w = $r.Right - $r.Left; $ht = $r.Bottom - $r.Top
  $bmp = New-Object Drawing.Bitmap($w, $ht, [Drawing.Imaging.PixelFormat]::Format32bppArgb)
  $g = [Drawing.Graphics]::FromImage($bmp)
  $g.CopyFromScreen($r.Left, $r.Top, 0, 0, (New-Object Drawing.Size($w, $ht)))
  $out = Join-Path $raw "$k.png"
  $bmp.Save($out, [Drawing.Imaging.ImageFormat]::Png)
  $g.Dispose(); $bmp.Dispose()
  Write-Host ("[$k] captured ${w}x${ht} -> " + $out.Substring($root.Length+1))
  # close the paused window (send Enter to its process tree via kill)
  try { $p.Kill(); Get-Process -Name cmd -EA SilentlyContinue | Where-Object { $_.StartTime -eq $p.StartTime } | Stop-Process -Force -EA SilentlyContinue } catch {}
}
Write-Host 'done.'
