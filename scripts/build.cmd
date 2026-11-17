@echo off
rem build.cmd — ambiente MSVC x64 + CMake/Ninja do VS + ctest
setlocal
set VS=C:\Program Files\Microsoft Visual Studio\2022\Community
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
