
# ci.ps1 - full verification gate: build, unit+integ,
# static gates: no gotos in library sources (see CODING_STYLE rule 8),
# banned APIs, unnamed literals, clang-format drift; live scenario if network.
$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
$fail = 0
$vs = 'C:\Program Files\Microsoft Visual Studio\2022\Community'
# prefer the actual latest installed edition (vswhere), fall back to Community
$vw = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $vw) {
    $p = (& $vw -latest -products * -property installationPath | Select-Object -First 1)
    if ($p) { $vs = $p }
}
$ctest = Join-Path $vs 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\ctest.exe'
$build = Join-Path $root 'build\windows-x64-msvc-debug\projects\ninja'
& (Join-Path $root 'scripts\build.cmd')
if ($LASTEXITCODE) { Write-Host 'BUILD FAILED'; exit 1 }
Push-Location $build
& $ctest --test-dir $build -j 8 -L unit --output-on-failure 2>&1 | Out-Null
if ($LASTEXITCODE) { Write-Host 'UNIT FAILED'; $fail = 1 }
& $ctest --test-dir $build -L integ --output-on-failure 2>&1 | Out-Null
if ($LASTEXITCODE) { Write-Host 'INTEG FAILED'; $fail = 1 }
Pop-Location
# static gates (library sources only: sources/tormin/, organized per torspec book)
$src = Join-Path $root 'sources'
$srcAll = Get-ChildItem $src -Include *.c,*.h -Recurse | ForEach-Object FullName
$g = Select-String -Path ((Get-ChildItem (Join-Path $root 'sources'),(Join-Path $root 'include'),(Join-Path $root 'tests'),(Join-Path $root 'tools') -Include *.c,*.h -Recurse | ForEach-Object FullName)) -Pattern '\bgoto\s+\w+'
if ($g) { Write-Host 'GOTO (forbidden by CODING_STYLE rule 8):'; $g | ForEach-Object { Write-Host ('  ' + $_.Path.Substring($root.Length+1) + ':' + $_.LineNumber) }; $fail = 1 }
$bad = Select-String -Path $srcAll -Pattern '\bstrcpy\s*\(|\bsprintf\s*\(|\bstrcat\s*\(' |
       Where-Object { $_.Line -notmatch '//' }
if ($bad) { Write-Host 'BANNED API:'; $bad | ForEach-Object { Write-Host ('  ' + $_.Path.Substring($root.Length+1) + ':' + $_.LineNumber) }; $fail = 1 }
$magic = Select-String -Path $srcAll `
    -Pattern '\b(509|514|512|1018|498|30000|25000|15000|12000|5000|2000|1500|4096|65535|3600|495)\b' |
    Where-Object { $_.Filename -ne 'proto.h' -and $_.Line -notmatch '^\s*(/\*|\*|//)' -and $_.Line -notmatch '/\*.*\*/' }
if ($magic) { Write-Host 'UNNAMED LITERALS (cite/name them in proto.h):'; $magic | ForEach-Object { Write-Host ('  ' + $_.Path.Substring($root.Length+1) + ':' + $_.LineNumber + ': ' + $_.Line.Trim().Substring(0, [Math]::Min(70, $_.Line.Trim().Length))) } }
# ADR-013 purity gate: the protocol core includes neither OS headers nor
# any crypto/TLS library; those live only in sources/tormin-cli/backends/.
$core = Get-ChildItem (Join-Path $root 'sources\tormin\protocol') -Include *.c,*.h -Recurse | ForEach-Object FullName
$leak = Select-String -Path $core -Pattern '#include <(winsock2|ws2tcpip|windows|direct|sys/|openssl/)'
if ($leak) { Write-Host 'CORE LEAK (ADR-013):'; $leak | ForEach-Object { Write-Host ('  ' + $_.Path.Substring($root.Length+1) + ':' + $_.LineNumber) }; $fail = 1 }
# format gate: repo must be clang-format clean (style in docs/CODING_STYLE.md)
$CF = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\Llvm\x64\bin\clang-format.exe'
if (Test-Path $CF) {
  Push-Location $root
  $un = & $CF --dry-run -Werror --style=file (Get-ChildItem sources,include\tormin,tests,tools -Include *.c,*.h -Recurse | ForEach-Object FullName) 2>&1 |
        Where-Object { "$_" -match 'warning|error' }
  Pop-Location
  if ($un) { Write-Host 'FORMAT DRIFT (run clang-format -i):'; $un | Select-Object -First 8 | ForEach-Object { Write-Host ('  ' + "$_") }; $fail = 1 }
}
# identifier gate: public-header parameter names (CODING_STYLE rule 10;
# GLOSSARY parameter vocabulary). include/tormin/.clang-tidy carries the
# scoped check set (readability-identifier-length, IgnoredNames n/i/j/k).
$CT = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\Llvm\x64\bin\clang-tidy.exe'
if (-not (Test-Path $CT)) {
  $vsCT = Join-Path $vs 'VC\Tools\Llvm\x64\bin\clang-tidy.exe'
  if (Test-Path $vsCT) { $CT = $vsCT }
}
if (Test-Path $CT) {
  $tidy = & $CT (Join-Path $root 'include\tormin\tormin.h') -- -std=c99 2>&1 |
          Where-Object { "$_" -match 'warning|error' }
  if ($tidy) {
    Write-Host 'HEADER NAMING (CODING_STYLE rule 10 - see GLOSSARY parameter vocabulary):'
    $tidy | Select-Object -First 8 | ForEach-Object { Write-Host ('  ' + "$_") }
    $fail = 1
  }
} else { Write-Host 'HEADER NAMING GATE: clang-tidy unavailable' }
# portable security-skill gates: deterministic pre-pass of the audit skill
# (POSIX sh; the only audit script - no PowerShell variant by design).
$aud = Join-Path $root '.agents\skills\c-security-audit\scripts\audit.sh'
$sh = (Get-Command sh.exe -ErrorAction SilentlyContinue).Source
if (-not $sh) {
  $g = Get-Command git.exe -ErrorAction SilentlyContinue
  if ($g) { $c = Join-Path (Split-Path (Split-Path $g.Source)) 'bin\sh.exe'; if (Test-Path $c) { $sh = $c } }
}
if ($sh -and (Test-Path $aud)) {
  Push-Location $root
  & $sh $aud .
  $rc = $LASTEXITCODE
  Pop-Location
  if ($rc) { Write-Host 'SKILL GATE: violations above'; $fail = 1 }
} else { Write-Host 'SKILL GATE: sh or audit.sh unavailable'; $fail = 1 }
# public-surface gate: a consumer that sees only include/tormin/tormin.h
& $ctest --test-dir $build -R '^api_proof$' --output-on-failure
if ($LASTEXITCODE) { $fail = 1 }
# live (optional)
$tcp = New-Object Net.Sockets.TcpClient
try { $ar = $tcp.BeginConnect('1.1.1.1',443,$null,$null); $up = $ar.AsyncWaitHandle.WaitOne(3000,$false) -and $tcp.Connected } catch { $up = $false }
$tcp.Close()
if ($up) {
  Push-Location $build
  $registered = (& $ctest --test-dir $build -N -L live 2>&1 | Out-String) -match 'Total Tests:\s*[1-9]'
  if (-not $registered) { Write-Host 'LIVE SKIPPED (build without -DTORMIN_LIVE=ON)' }
  else {
    & $ctest --test-dir $build -L live --output-on-failure 2>&1 | Out-Null
    if ($LASTEXITCODE) { Write-Host 'LIVE FAILED'; $fail = 1 } else { Write-Host 'LIVE PASSED' }
  }
  Pop-Location
} else { Write-Host 'LIVE SKIPPED (no network)' }
if ($fail) { Write-Host 'CI: FAILED'; exit 1 } else { Write-Host 'CI: GREEN'; exit 0 }
