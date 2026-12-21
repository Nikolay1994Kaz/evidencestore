@echo off
rem Сценарий входа групповой политики (папку готовит gpo-share.ps1): настройка
rem Claude Code и Codex человека по его файлу %USERNAME%.essetup в той же папке,
rem от его имени и без прав администратора (essetup.exe -user). Нет файла — нет
rem и настройки. Итог — в %LOCALAPPDATA%\evidencestore\essetup.log.
setlocal
set "file=%~dp0%USERNAME%.essetup"
if not exist "%file%" exit /b 0
if not exist "%LOCALAPPDATA%\evidencestore" mkdir "%LOCALAPPDATA%\evidencestore"
"%~dp0essetup.exe" -user -file "%file%" -no-pause > "%LOCALAPPDATA%\evidencestore\essetup.log" 2>&1
exit /b %ERRORLEVEL%
