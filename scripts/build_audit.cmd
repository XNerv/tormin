@echo off
rem build_audit.cmd - build and test the strict Windows audit profile.
setlocal EnableDelayedExpansion
set "VS=C:\Program Files\Microsoft Visual Studio\2022\Community"
set "VW=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "!VW!" for /f "usebackq delims=" %%i in (`"!VW!" -latest -products * -property installationPath`) do set "VS=%%i"
if not exist "%VS%\Common7\Tools\VsDevCmd.bat" set "VS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools"
set "CMAKE_DIR=%VS%\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin"
set "NINJA_DIR=%VS%\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja"
set "CTEST=%CMAKE_DIR%\ctest.exe"
set "P=%~dp0.."
call "%VS%\Common7\Tools\VsDevCmd.bat" -arch=amd64 -no_logo
if errorlevel 1 exit /b 1
set "PATH=%NINJA_DIR%;%PATH%"
pushd "%P%"
"%CMAKE_DIR%\cmake.exe" --preset windows-x64-msvc-audit
if errorlevel 1 goto :error
"%CMAKE_DIR%\cmake.exe" --build --preset windows-x64-msvc-audit
if errorlevel 1 goto :error
"%CTEST%" --test-dir "%P%\build\windows-x64-msvc-audit\projects\ninja" -j 8 -L unit --output-on-failure
if errorlevel 1 goto :error
popd
endlocal
exit /b 0
:error
popd
endlocal
exit /b 1
