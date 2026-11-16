@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  py -3 -m venv .venv
  if errorlevel 1 goto failed
)
set NEED_INSTALL=1
if exist ".venv\requirements-installed.txt" (
  fc /b requirements.txt .venv\requirements-installed.txt >nul 2>&1
  if not errorlevel 1 set NEED_INSTALL=0
)
if "%NEED_INSTALL%"=="1" (
  .venv\Scripts\python.exe -m pip install --upgrade pip
  if errorlevel 1 goto failed
  .venv\Scripts\python.exe -m pip install -r requirements.txt
  if errorlevel 1 goto failed
  copy /y requirements.txt .venv\requirements-installed.txt >nul
)
.venv\Scripts\python.exe app.py
if errorlevel 1 goto failed
goto done
:failed
echo NETWATCH startup failed. Review the error shown above.
pause
exit /b 1
:done
