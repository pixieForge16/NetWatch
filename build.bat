@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Create the project virtual environment before building.
  exit /b 1
)
echo Installing pinned build and application dependencies...
.venv\Scripts\python.exe -m pip install -r requirements.txt -r requirements-dev.txt -r requirements-discovery.txt -r requirements-build.txt
if errorlevel 1 goto failed
echo Running complete test suite before packaging...
.venv\Scripts\python.exe -m pytest -q
if errorlevel 1 goto failed
echo Cleaning only generated package outputs...
.venv\Scripts\python.exe scripts\clean_build.py
if errorlevel 1 goto failed
echo Building one-folder NETWATCH executable...
.venv\Scripts\python.exe -m PyInstaller --noconfirm --clean packaging\netwatch.spec
if errorlevel 1 goto failed
echo Build complete: %~dp0dist\NETWATCH\NETWATCH.exe
goto done
:failed
echo NETWATCH build failed. Review the command output above.
pause
exit /b 1
:done
