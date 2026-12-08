@echo off
rem build.cmd - MSVC x64 + CMake/Ninja from VS + ctest
setlocal EnableDelayedExpansion
set VS=C:\Program Files\Microsoft Visual Studio\2022\Community
rem prefer the actual latest installed edition (vswhere), fall back to Community
set "VW=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "!VW!" for /f "usebackq delims=" %%i in (`"!VW!" -latest -products * -property installationPath`) do set "VS=%%i"
set CMAKE="%VS%\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
set NINJA="%VS%\Common7\IDE\CommonExtensions\Microsoft\CMake\Ninja"
set P=%~dp0..
call "%VS%\Common7\Tools\VsDevCmd.bat" -arch=amd64 -no_logo
set PATH=%NINJA%;%PATH%
%CMAKE% -S "%P%" -B "%P%\build" -G Ninja -DCMAKE_BUILD_TYPE=Debug
if errorlevel 1 exit /b 1
%CMAKE% --build "%P%\build"
if errorlevel 1 exit /b 1
endlocal
