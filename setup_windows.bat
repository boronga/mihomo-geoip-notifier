@echo off
setlocal
cd /d "%~dp0"

set "PY_CMD="
where python >nul 2>nul
if %errorlevel%==0 set "PY_CMD=python"
if not defined PY_CMD (
    where py >nul 2>nul
    if %errorlevel%==0 set "PY_CMD=py -3"
)
if not defined PY_CMD (
    echo [ERROR] Python 3.9+ not found in PATH. Please install Python and check "Add Python to PATH".
    pause
    exit /b 1
)

%PY_CMD% -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)"
if %errorlevel% neq 0 (
    echo [ERROR] Python 3.9+ is required.
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo Creating virtual environment in .venv ...
    %PY_CMD% -m venv .venv
    if %errorlevel% neq 0 (
        echo [ERROR] Failed to create .venv.
        pause
        exit /b 1
    )
)

echo Installing Windows dependencies ...
".venv\Scripts\python.exe" -m pip install --upgrade pip >nul 2>nul
".venv\Scripts\python.exe" -m pip install -r "%~dp0requirements-windows.txt"
if %errorlevel% neq 0 (
    echo [ERROR] Failed to install dependencies.
    pause
    exit /b 1
)

call "%~dp0install_startup.bat" /nopause
call "%~dp0start.bat"
echo Setup complete. The tray icon should appear near the taskbar clock.
exit /b 0
