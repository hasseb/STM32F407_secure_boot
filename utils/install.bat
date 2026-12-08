@echo off
setlocal DisableDelayedExpansion

rem Usage: install.bat [path-to-signed-application.bin]
rem The signed image goes at 0x08020000; the application must be linked at 0x08020400.
if not "%~2"=="" (
    echo Usage: %~nx0 [path-to-signed-application.bin]
    exit /b 1
)

set "DFU_UTIL=%~dp0dfu-util.exe"
set "BINARY=%~dp0..\example_application\Release\example_application_signed.bin"
if not "%~1"=="" set "BINARY=%~1"

if not exist "%DFU_UTIL%" (
    echo Error: dfu-util.exe not found next to this script.
    exit /b 1
)
if not exist "%BINARY%" (
    echo Error: binary not found: "%BINARY%"
    exit /b 1
)

for %%F in ("%BINARY%") do set "BINARY_SIZE=%%~zF"
if %BINARY_SIZE% LEQ 0 (
    echo Error: binary is empty.
    exit /b 1
)

echo Installing "%BINARY%" at 0x08020000 using USB DFU...
"%DFU_UTIL%" -d 0483:df11 -a 0 -s 0x08020000 -D "%BINARY%"
if errorlevel 1 (
    echo Error: DFU download failed.
    exit /b 1
)

echo Download completed. Reset the device to start the application.
exit /b 0