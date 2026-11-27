@echo off
setlocal
cd /d "%~dp0"

set "TWILIGHT_PLUGIN_PATH=%~dp0plugins"
if exist "%ProgramFiles%\Wireshark\tshark.exe" set "PATH=%ProgramFiles%\Wireshark;%PATH%"
if exist "%ProgramFiles%\Zeek\bin\zeek.exe" set "PATH=%ProgramFiles%\Zeek\bin;%PATH%"
if exist "%ProgramFiles%\Zeek\zeek.exe" set "PATH=%ProgramFiles%\Zeek;%PATH%"
if exist "%ProgramFiles%\Suricata\suricata.exe" set "PATH=%ProgramFiles%\Suricata;%PATH%"
if exist "%ProgramFiles(x86)%\Suricata\suricata.exe" set "PATH=%ProgramFiles(x86)%\Suricata;%PATH%"

if /I "%~1"=="doctor" goto doctor

if not exist "%~dp0Twilight\Twilight.exe" (
  echo [TWILIGHT] Twilight.exe was not found. Extract the whole ZIP before running it.
  pause
  exit /b 2
)

echo [TWILIGHT] Checking optional external tools...
if exist "%~dp0TwilightCLI\TwilightCLI.exe" (
  "%~dp0TwilightCLI\TwilightCLI.exe" doctor
  echo.
)

echo [TWILIGHT] Starting the desktop application...
"%~dp0Twilight\Twilight.exe"
if errorlevel 1 (
  echo.
  echo [TWILIGHT] The application exited with an error.
  pause
  exit /b 1
)
exit /b 0

:doctor
if not exist "%~dp0TwilightCLI\TwilightCLI.exe" (
  echo [TWILIGHT] TwilightCLI.exe was not found. Extract the whole ZIP before running it.
  pause
  exit /b 2
)
"%~dp0TwilightCLI\TwilightCLI.exe" doctor
echo.
echo Close this window when you have reviewed the diagnostic result.
pause
exit /b 0
