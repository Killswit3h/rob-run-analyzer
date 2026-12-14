@echo off
setlocal
cd /d "%~dp0"

REM --- 1. Administrator rights (same as right-click > Run as administrator). ---
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting administrator rights - click "Yes" on the prompt.
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

title Rob Run Analyzer - auto run

set LAUNCHED=0

REM --- 2. Make sure the game and the cheat are running; start them if not. ---
echo Checking ROB RUN...
tasklist /NH /FI "IMAGENAME eq ROB RUN.exe" 2>nul | find /I "ROB RUN.exe" >nul
if errorlevel 1 (
    echo   Not running - starting it.
    tasklist /NH /FI "IMAGENAME eq Steam.exe" 2>nul | find /I "Steam.exe" >nul
    if errorlevel 1 (
        echo   Steam is not running either - starting Steam first.
        start "" "C:\Program Files (x86)\Steam\steam.exe"
        timeout /t 15 /nobreak >nul
    )
    start "" "E:\SteamLibrary\steamapps\common\Rob Run\ROB RUN.exe"
    set LAUNCHED=1
) else (
    echo   Already running.
)

echo Checking hardwareui...
tasklist /NH /FI "IMAGENAME eq hardwareui.exe" 2>nul | find /I "hardwareui.exe" >nul
if errorlevel 1 (
    echo   Not running - starting it.
    start "" "C:\Users\pedro\Downloads\hardwareui.exe"
    set LAUNCHED=1
) else (
    echo   Already running.
)

if %LAUNCHED%==1 (
    echo Giving freshly started programs a moment to come up...
    timeout /t 15 /nobreak >nul
)

REM --- 3. The whole job, headless: discovery, approvals, analysis, report, ZIP. ---
set "EXE=%~dp0RobRunAnalyzer.exe"
set "WAITED=0"
:waitforexe
if exist "%EXE%" goto exeok
if exist "%ProgramFiles%\RobRunAnalyzer\RobRunAnalyzer.exe" (
    set "EXE=%ProgramFiles%\RobRunAnalyzer\RobRunAnalyzer.exe"
    goto exeok
)
if exist "%LOCALAPPDATA%\Programs\RobRunAnalyzer\RobRunAnalyzer.exe" (
    set "EXE=%LOCALAPPDATA%\Programs\RobRunAnalyzer\RobRunAnalyzer.exe"
    goto exeok
)
if %WAITED% geq 180 (
    echo ============================================================
    echo  RobRunAnalyzer.exe was not found:
    echo    - next to this .cmd, in "%~dp0"
    echo    - in C:\Program Files\RobRunAnalyzer
    echo    - in %LOCALAPPDATA%\Programs\RobRunAnalyzer
    echo.
    echo  This folder currently contains:
    echo.
    dir /b "%~dp0"
    echo.
    echo  Fix: run RobRunAnalyzer-Setup.exe from the GitHub
    echo  release, or copy the whole RobRunAnalyzer-pub folder
    echo  here and let the copy or sync finish. Then run this
    echo  .cmd again.
    echo ============================================================
    pause
    exit /b 9009
)
set /a WAITED+=5
echo RobRunAnalyzer.exe is not here yet - waiting... (%WAITED%s)
timeout /t 5 /nobreak >nul
goto waitforexe
:exeok

"%EXE%" --auto --seconds 600
set CODE=%errorlevel%

echo.
if %CODE%==0 (
    echo ============================================================
    echo  DONE. The report ZIP path is printed above, in
    echo  Documents\RobRunAnalyzer\Reports. Open summary.html
    echo  inside the ZIP folder to see the report.
    echo ============================================================
) else (
    echo ============================================================
    echo  FAILED with exit code %CODE%.
    echo  Details: %TEMP%\RobRunAnalyzer-auto-error.txt
    echo  Common causes: the game or cheat was not running, or the
    echo  game had not reached its menu when the run started.
    echo ============================================================
)
pause