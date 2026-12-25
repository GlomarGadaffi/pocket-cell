@echo off
rem Usage: tools\hosttest.cmd [build-dir]   Native host tests with MSVC and Ninja.
setlocal
set "BD=%~1"
if "%BD%"=="" set "BD=build-host"
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
cd /d "%~dp0.." || exit /b 1
cmake -S host -B "%BD%" -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_C_COMPILER=cl || exit /b 1
cmake --build "%BD%" -j 2 || exit /b 1
ctest --test-dir "%BD%" --output-on-failure || exit /b 1
