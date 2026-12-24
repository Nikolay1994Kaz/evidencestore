@echo off
rem A double click: asks for the rights of an administrator and starts install.ps1,
rem which asks what the office needs. Options go to it as they are:
rem     install.cmd -Status
setlocal
set "SELF=%~f0"
set "ARGS=%*"
rem HOLD: the window is this script's own (a double click, or the one with the
rem rights of an administrator) and closes at the end, so it waits for a key.
set "HOLD="
if "%~1"=="--window" set "HOLD=1"
if defined HOLD set "ARGS=%ARGS:~9%"
if not defined ARGS set "HOLD=1"
fltmc >nul 2>&1
if errorlevel 1 (
  powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath $env:SELF -Verb RunAs -ArgumentList ('--window ' + $env:ARGS)"
  exit /b
)
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %ARGS%
set "CODE=%errorlevel%"
if defined HOLD if not defined CI (
  echo.
  pause
)
exit /b %CODE%
