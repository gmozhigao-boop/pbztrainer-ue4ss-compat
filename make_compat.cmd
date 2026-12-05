@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Run install_dependencies.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -X utf8 patch_trainer.py %*
pause
