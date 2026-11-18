# run the live Tor-network scenario (bootstrap + circuit + public IP fetch)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
$build = Join-Path $root 'build'
if (-not (Test-Path (Join-Path $build 'lt_live.exe'))) {
    & (Join-Path $root 'scripts\build.cmd')
}
$env:PATH = (Join-Path $root 'third_party\bin') + ';' + $env:PATH
Push-Location $build
& .\lt_live.exe (Join-Path $root 'tests\fixtures')
$code = $LASTEXITCODE
Pop-Location
exit $code
