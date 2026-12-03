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
    pause
    exit /b 1
)

start "" "%PYW_EXE%" "%~dp0google_ip_notifier.py" %*
exit /b 0
