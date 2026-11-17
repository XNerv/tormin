
# ci.ps1 — full offline verification gate: build (incl. /W4 sweep), unit+integ,
# static gates (magic-number & banned-API greps), live scenario if network.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
$fail = 0
& (Join-Path $root 'scripts\build.cmd')
if ($LASTEXITCODE) { Write-Host 'BUILD FAILED'; exit 1 }
Push-Location (Join-Path $root 'build')
$ctest = 'C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\ctest.exe'
& $ctest -L unit 2>&1 | Out-Null
if ($LASTEXITCODE) { Write-Host 'UNIT FAILED'; $fail = 1 }
& $ctest -L integ 2>&1 | Out-Null
if ($LASTEXITCODE) { Write-Host 'INTEG FAILED'; $fail = 1 }
Pop-Location
# static gates
$src = Join-Path $root 'src'
$bad = Select-String -Path (Join-Path $src '*.c') -Pattern '\bstrcpy\s*\(|\bsprintf\s*\(|\bstrcat\s*\(' |
       Where-Object { $_.Line -notmatch '//' }
if ($bad) { Write-Host 'BANNED API:'; $bad | ForEach-Object { Write-Host ('  ' + $_.Filename + ':' + $_.LineNumber) }; $fail = 1 }
$magic = Select-String -Path (Join-Path $src '*.c') -Pattern '(?<!!=)\s(509|514|1018)\b' |
         Where-Object { $_.Filename -ne 'proto.h' -and $_.Line -notmatch '/\*' }
if ($magic) { Write-Host 'UNNAMED CELL SIZE LITERALS (use proto.h):'; $magic | ForEach-Object { Write-Host ('  ' + $_.Filename + ':' + $_.LineNumber) } }
# live (optional)
$tcp = New-Object Net.Sockets.TcpClient
try { $ar = $tcp.BeginConnect('1.1.1.1',443,$null,$null); $up = $ar.AsyncWaitHandle.WaitOne(3000,$false) -and $tcp.Connected } catch { $up = $false }
$tcp.Close()
if ($up) {
  Push-Location (Join-Path $root 'build')
  & $ctest -L live 2>&1 | Out-Null
  if ($LASTEXITCODE) { Write-Host 'LIVE FAILED'; $fail = 1 } else { Write-Host 'LIVE PASSED' }
  Pop-Location
} else { Write-Host 'LIVE SKIPPED (no network)' }
if ($fail) { Write-Host 'CI: FAILED'; exit 1 } else { Write-Host 'CI: GREEN'; exit 0 }
