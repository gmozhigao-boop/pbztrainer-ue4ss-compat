@echo off
setlocal
cd /d "%~dp0"
py -3 -m venv .venv
if errorlevel 1 (
  echo Install 64-bit Python and the Python Launcher, then try again.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
  echo Dependency installation failed. Check the network and try again.
  pause
  exit /b 1
)
echo Dependencies are ready. Run make_compat.cmd next.
pause
