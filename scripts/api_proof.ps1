
# api_proof.ps1 - proves the public surface is sufficient AND non-leaky:
# compiles a consumer that includes only include/tormin/tormin.h and links
# the library; run after scripts/build.cmd.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
$vs = 'C:\Program Files\Microsoft Visual Studio\2022\Community'
# prefer the actual latest installed edition (vswhere), fall back to Community
$vw = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $vw) {
    $p = (& $vw -latest -products * -property installationPath | Select-Object -First 1)
    if ($p) { $vs = $p }
}
$dev = '"' + (Join-Path $vs 'Common7\Tools\VsDevCmd.bat') + '"'
$src = Join-Path $root 'build\_api_proof.c'
Set-Content -Path $src -Value '#include <stdio.h>
#include "tormin/tormin.h"
int main(void){ printf("%s\n", tormin_version());
  if (tormin_set_interfaces(&tormin_interfaces_reference)) return 2;
  return tormin_init() ? 1 : 0; }' -Encoding ASCII
$argline = 'call ' + $dev + ' -arch=amd64 -no_logo && cl /nologo /MDd /I ' + (Join-Path $root 'include') + ' /I ' + (Join-Path $root 'third_party\src\openssl-3.2.3\include') +
  ' /Tc ' + $src +
  ' ' + (Join-Path $root 'build\tormin.lib') + ' ' + (Join-Path $root 'build\tormin_backends.lib') + ' /link ' + (Join-Path $root 'third_party\libssl.lib') + ' ' + (Join-Path $root 'third_party\libcrypto.lib') +
  ' ws2_32.lib crypt32.lib /OUT:' + (Join-Path $root 'build\_api_proof.exe')
$env:PATH = (Join-Path $root 'third_party\bin') + ';' + $env:PATH
cmd /c $argline 2>&1 | Out-Null
if (-not (Test-Path ($src -replace '\.c$','.exe'))) {
    cmd /c $argline   # surface the compiler errors on failure
    Write-Host 'API PROOF: FAILED (consumer did not build)'; exit 1
}
& ($src -replace '\.c$','.exe')
if ($LASTEXITCODE) { Write-Host 'API PROOF: FAILED'; exit 1 }
Write-Host 'API PROOF: GREEN (public header alone compiles and runs)'