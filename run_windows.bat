@echo off
setlocal
cd /d "%~dp0"
echo ==============================================
echo   NETWORK WATCH - PS-05 LOCAL LAUNCHER
echo ==============================================
where py >nul 2>nul
if errorlevel 1 (
  echo Python Launcher was not found. Install Python 3.11 or newer from python.org.
  echo During installation, enable the Python PATH option.
  pause
  exit /b 1
)
py -3 -c "import sys; print('Using Python', sys.version.split()[0]); sys.exit(0 if sys.version_info >= (3, 11) else 1)"
if errorlevel 1 (
  echo Python 3.11 or newer is required.
  pause
  exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
  echo Creating the project virtual environment...
  py -3 -m venv .venv
  if errorlevel 1 goto failed
)
echo Installing or checking project dependencies...
".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto failed
echo.
echo Checking ports 8501-8599. The launcher will select a free port automatically.
".venv\Scripts\python.exe" launch.py
if errorlevel 1 goto failed
goto end
:failed
echo.
echo Network Watch could not start. Read the error above and check README.md.
pause
:end
endlocal
