@echo off
setlocal
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\Publish.ps1" -Runtimes win-x64
if errorlevel 1 (
    echo Windows publish failed. See the error above.
    pause
    exit /b 1
)
start "" explorer.exe "%~dp0artifacts\publish\win-x64"
exit /b 0
