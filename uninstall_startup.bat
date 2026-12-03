@echo off
setlocal

set "REG_KEY=HKCU\Software\Microsoft\Windows\CurrentVersion\Run"
set "REG_VAL=ClashVergeGoogleIpNotifier"

reg delete "%REG_KEY%" /v "%REG_VAL%" /f >nul 2>nul
if %errorlevel%==0 (
    echo Startup entry removed: %REG_VAL%
) else (
    echo Startup entry was not present.
)
exit /b 0
