@echo off
setlocal
where py >nul 2>nul
if %ERRORLEVEL% EQU 0 (
  py -3 "%~dp0ven.py" %*
  exit /b %ERRORLEVEL%
)
where python >nul 2>nul
if %ERRORLEVEL% EQU 0 (
  python "%~dp0ven.py" %*
  exit /b %ERRORLEVEL%
)

echo ven requires Python 3 to be installed and available on PATH.
exit /b 1
