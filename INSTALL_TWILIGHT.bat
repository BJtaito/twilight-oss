@echo off
setlocal
cd /d "%~dp0"
echo TWILIGHT will verify this extracted package before installing it.
echo No administrator elevation, download, or automatic launch is performed.
echo.
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-Twilight.ps1"
set "TWILIGHT_INSTALL_EXIT=%ERRORLEVEL%"
echo.
if not "%TWILIGHT_INSTALL_EXIT%"=="0" (
  echo Installation stopped with exit code %TWILIGHT_INSTALL_EXIT%.
) else (
  echo Installation and post-install verification completed.
)
pause
exit /b %TWILIGHT_INSTALL_EXIT%
