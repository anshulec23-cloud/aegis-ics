@echo off
REM Aegis ICS portable red-team drill - double-click launcher (Windows).
REM Finds the running Aegis software and runs the staged attack campaign.
setlocal
cd /d "%~dp0"

set PY=
where py >nul 2>nul && set PY=py
if "%PY%"=="" (where python >nul 2>nul && set PY=python)
if "%PY%"=="" (where python3 >nul 2>nul && set PY=python3)

if "%PY%"=="" (
  echo.
  echo   Python was not found on this machine.
  echo   Install Python 3 from https://www.python.org/downloads/ and run this again.
  echo.
  pause
  exit /b 1
)

"%PY%" "%~dp0aegis_redteam.py" %*
echo.
pause
