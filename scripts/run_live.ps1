# run_live.ps1 - run a live Tor-network scenario: -Scenario live (default)
# or onion. Verbose narration: add -DebugTrace (passes -v to lt_onion).
param(
    [ValidateSet('live', 'onion')] [string]$Scenario = 'live',
    [switch]$DebugTrace
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
$build = Join-Path $root 'build'
$exe = Join-Path $build ("lt_$Scenario.exe")
if (-not (Test-Path $exe)) {
    & (Join-Path $root 'scripts\build.cmd')
    if ($LASTEXITCODE) { exit 1 }
}
$env:PATH = (Join-Path $root 'third_party\bin') + ';' + $env:PATH
Push-Location $build
if ($DebugTrace) { & $exe '-v' } else { & $exe }
$code = $LASTEXITCODE
Pop-Location
exit $code
