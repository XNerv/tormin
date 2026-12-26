param([string]$BuildDir)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
if (-not $BuildDir) {
    $BuildDir = Join-Path $root 'build\windows-x64-msvc-debug\projects\ninja'
}

$ctestPath = $null
$ctestCommand = Get-Command ctest -ErrorAction SilentlyContinue
if ($ctestCommand) {
    $ctestPath = $ctestCommand.Source
}
if (-not $ctestPath) {
    $vs = 'C:\Program Files\Microsoft Visual Studio\2022\Community'
    $vw = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vw) {
        $p = (& $vw -latest -products * -property installationPath | Select-Object -First 1)
        if ($p) { $vs = $p }
    }
    $candidate = Join-Path $vs 'Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\ctest.exe'
    if (Test-Path $candidate) { $ctestPath = $candidate }
}
if (-not $ctestPath) {
    Write-Error 'ctest was not found; configure a build profile first.'
    exit 1
}

& $ctestPath --test-dir $BuildDir -R '^api_proof$' --output-on-failure
exit $LASTEXITCODE
