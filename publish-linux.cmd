@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\Publish.ps1" -Runtimes linux-x64
if errorlevel 1 (
    echo Linux publish failed. See the error above.
    pause
    exit /b 1
)
start "" explorer.exe "%~dp0artifacts\publish\linux-x64"
exit /b 0
