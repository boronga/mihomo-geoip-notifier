@echo off
setlocal
cd /d "%~dp0"

set "PYW_EXE=%~dp0.venv\Scripts\pythonw.exe"
if not exist "%PYW_EXE%" (
    for /f "delims=" %%I in ('where pythonw.exe 2^>nul') do (
        set "PYW_EXE=%%I"
        goto :found_pyw
    )
)

:found_pyw
if not exist "%PYW_EXE%" (
    echo [ERROR] pythonw.exe not found. Please run setup_windows.bat first.
    if /i not "%~1"=="/nopause" pause
    exit /b 1
)

set "REG_KEY=HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
set "REG_VAL=ClashVergeGoogleIpNotifier"
set "CMD_STR=\"%PYW_EXE%\" \"%~dp0google_ip_notifier.py\" --silent"

reg add "%REG_KEY%" /v "%REG_VAL%" /t REG_SZ /d "%CMD_STR%" /f >nul
if %errorlevel% neq 0 (
    echo [ERROR] Failed to write startup registry key.
    if /i not "%~1"=="/nopause" pause
    exit /b 1
)

echo Startup entry registered: %REG_VAL%
if /i not "%~1"=="/nopause" echo You can also double-click start.bat to run immediately.
exit /b 0
