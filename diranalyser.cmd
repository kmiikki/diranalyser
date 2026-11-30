@echo off
setlocal DisableDelayedExpansion
"%SystemRoot%\System32\where.exe" python.exe >nul 2>nul
if errorlevel 1 (
    echo Python was not found. Activate a Python 3.14 or later environment and try again. 1>&2
    exit /b 9009
)
python.exe "%~dp0diranalyser.py" %*
exit /b %errorlevel%
