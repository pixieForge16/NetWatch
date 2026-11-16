@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo NETWATCH virtual environment is missing. Nothing was removed.
  exit /b 1
)
.venv\Scripts\python.exe scripts\clean_build.py
if errorlevel 1 exit /b 1
echo Build outputs cleaned. User data and .venv were left untouched.
