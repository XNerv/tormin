# run_live.ps1 - run a live Tor-network scenario: -Scenario live (default)
# or onion. Verbose narration: add -DebugTrace (passes -v to lt_onion).
param(
    [ValidateSet('live', 'onion')] [string]$Scenario = 'live',
    [switch]$DebugTrace,
    [string]$BuildDir
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
if (-not $BuildDir) {
    $BuildDir = Join-Path $root 'build\windows-x64-msvc-debug\projects\ninja'
}
$build = $BuildDir
$exe = Join-Path $build ("lt_$Scenario.exe")
if (-not (Test-Path $exe)) {
    & (Join-Path $root 'scripts\build.cmd')
    if ($LASTEXITCODE) { exit 1 }
}
$env:PATH = (Join-Path $root 'third_party\bin') + ';' + $env:PATH
Push-Location $build
# native stderr narration is expected; keep it from becoming a terminating
# error record under EAP=Stop (PS 5.1)
$ErrorActionPreference = 'Continue'
if ($DebugTrace) { & $exe '-v' } else { & $exe }
$code = $LASTEXITCODE
$ErrorActionPreference = 'Stop'
Pop-Location
exit $code
