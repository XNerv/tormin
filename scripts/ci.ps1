
# ci.ps1 - full verification gate: build, unit+integ,
# static gates: no gotos in library sources (see CODING_STYLE rule 8)
$g = Select-String -Path (Join-Path $src '*.c') -Pattern 'gotos+w+'
if ($g) { Write-Host 'GOTO (structure instead):'; $g | ForEach-Object { Write-Host ('  ' + $_.Filename + ':' + $_.LineNumber) }; $fail = 1 }
# static gates (banned APIs, unnamed literals), live scenario if network.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
$fail = 0
& (Join-Path $root 'scripts\build.cmd')
if ($LASTEXITCODE) { Write-Host 'BUILD FAILED'; exit 1 }
Push-Location (Join-Path $root 'build')
$ctest = 'C:\Program Files\Microsoft Visual Studio\2022\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\ctest.exe'-j 8 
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
$magic = Select-String -Path (Join-Path $root 'src\*.c'), (Join-Path $root 'src\*.h') `
    -Pattern '\b(509|514|512|1018|498|30000|25000|15000|12000|5000|2000|1500|4096|65535|3600|495)\b' |
    Where-Object { $_.Filename -ne 'proto.h' -and $_.Line -notmatch '^\s*(/\*|\*|//)' -and $_.Line -notmatch '/\*.*\*/' }
if ($magic) { Write-Host 'UNNAMED LITERALS (cite/name them in proto.h):'; $magic | ForEach-Object { Write-Host ('  ' + $_.Filename + ':' + $_.LineNumber + ': ' + $_.Line.Trim().Substring(0, [Math]::Min(70, $_.Line.Trim().Length))) } }
# format gate: repo must be clang-format clean (style in docs/CODING_STYLE.md)
$CF = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\Llvm\x64\bin\clang-format.exe'
if (Test-Path $CF) {
  Push-Location $root
  $un = & $CF --dry-run -Werror --style=file (Get-ChildItem src,include\tormin -Include *.c,*.h -Recurse | ForEach-Object FullName) 2>&1 |
        Where-Object { "$_" -match 'warning|error' }
  Pop-Location
  if ($un) { Write-Host 'FORMAT DRIFT (run clang-format -i):'; $un | Select-Object -First 8 | ForEach-Object { Write-Host ('  ' + "$_") }; $fail = 1 }
}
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
