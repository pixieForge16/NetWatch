@echo off
setlocal
cd /d "%~dp0"

set "APP_EXE=%~dp0dist\NETWATCH\NETWATCH.exe"
set "ISS_FILE=%~dp0installer\NETWATCH.iss"
set "OUTPUT_FILE=%~dp0dist\installer\NETWATCH-Setup.exe"
set "ISCC="

if not exist "%APP_EXE%" (
  echo Packaged NETWATCH executable was not found:
  echo   %APP_EXE%
  echo Run build.bat first, then retry build_installer.bat.
  exit /b 1
)

if not exist "%ISS_FILE%" (
  echo Installer definition was not found:
  echo   %ISS_FILE%
  exit /b 1
)

if exist "%ProgramFiles%\Inno Setup 7\ISCC.exe" set "ISCC=%ProgramFiles%\Inno Setup 7\ISCC.exe"
if not defined ISCC if exist "%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe" set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if not defined ISCC if exist "%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not defined ISCC (
  where ISCC.exe >nul 2>&1
  if not errorlevel 1 set "ISCC=ISCC.exe"
)

if not defined ISCC (
  echo Inno Setup compiler ISCC.exe was not found.
  echo Install Inno Setup 7 or Inno Setup 6 from https://jrsoftware.org/isinfo.php
  echo Or add the folder containing ISCC.exe to PATH, then retry.
  echo Nothing was downloaded or installed automatically.
  exit /b 1
)

if not exist "%~dp0dist\installer" mkdir "%~dp0dist\installer"
if errorlevel 1 (
  echo Could not create installer output directory:
  echo   %~dp0dist\installer
  exit /b 1
)

echo Compiling NETWATCH installer with:
echo   %ISCC%
"%ISCC%" "%ISS_FILE%"
if errorlevel 1 (
  echo Inno Setup compilation failed.
  exit /b 1
)

if not exist "%OUTPUT_FILE%" (
  echo Compiler returned success but installer was not found:
  echo   %OUTPUT_FILE%
  exit /b 1
)

echo Installer build succeeded:
echo   %OUTPUT_FILE%
for %%F in ("%OUTPUT_FILE%") do echo   Size: %%~zF bytes
exit /b 0
