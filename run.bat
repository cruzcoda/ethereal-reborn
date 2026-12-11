@echo off
setlocal EnableDelayedExpansion
title Ethereal Reborn
cd /d "%~dp0"

rem ============================================================
rem  Ethereal Reborn - step-by-step installer and launcher
rem  Safe to run repeatedly: a fresh install runs every step,
rem  an existing install skips straight to starting the site.
rem ============================================================

echo.
echo  ============================================
echo   Ethereal Reborn - Setup and Launch
echo  ============================================
echo.

rem ---- Command modes: run.bat stop | restart | check ----
if /i "%~1"=="stop" goto :stop_site
if /i "%~1"=="restart" call :kill_server

rem ---- [1/5] Locate Python 3.11+ -----------------------------
echo [1/5] Looking for Python...
set "PY="
python --version >nul 2>&1
if not errorlevel 1 set "PY=python"
if not defined PY (
    py -3 --version >nul 2>&1
    if not errorlevel 1 set "PY=py -3"
)
if not defined PY goto :no_python

for /f "delims=" %%v in ('%PY% -c "import sys; print('OK' if sys.version_info >= (3,11) else 'OLD')" 2^>^&1') do set "PYOK=%%v"
if "!PYOK!"=="OLD" goto :old_python
for /f "delims=" %%v in ('%PY% --version 2^>^&1') do set "PYVER=%%v"
echo   OK - !PYVER!
echo.

rem ---- [2/5] Private Python environment + dependencies -------
echo [2/5] Preparing the private Python environment...
if exist ".venv\Scripts\python.exe" (
    echo   OK - already installed, skipping.
) else (
    echo   First-time setup: downloading and installing the site's
    echo   dependencies. This may take a minute or two...
    %PY% -m venv .venv
    if errorlevel 1 goto :venv_fail
    ".venv\Scripts\python.exe" -m pip install --quiet --upgrade pip
    ".venv\Scripts\python.exe" -m pip install --quiet -r requirements.txt
    if errorlevel 1 goto :pip_fail
    echo   OK - dependencies installed.
)
echo.

rem ---- [3/5] Site files --------------------------------------
echo [3/5] Checking the site...
if not exist "app\main.py" (
    echo   The app folder containing the site files was not found in
    echo   this directory. Copy the full Ethereal Reborn folder here
    echo   and try again.
    echo.
    pause
    exit /b 1
)
if exist "data\ethereal.db" (
    echo   OK - existing site data found. Your rooms and characters are intact.
) else (
    echo   First run: the site will create its database and a default
    echo   administrator account - login: admin, password: changeme.
    echo   Please change that password after your first login!
)
echo.

rem ---- [4/5] Ready check -------------------------------------
echo [4/5] Final checks...
if not exist "requirements.txt" (
    echo   requirements.txt is missing from this folder. The site cannot
    echo   install its dependencies without it. Please copy the full
    echo   Ethereal Reborn folder and try again.
    echo.
    pause
    exit /b 1
)
echo   OK - ready to start.
echo.

if /i "%~1"=="check" (
    echo Check complete - the site is ready to start.
    echo Run this file again without the "check" option to launch it.
    exit /b 0
)

rem ---- [5/5] Start the site ----------------------------------
echo [5/5] Starting the site...
echo   The site will be available at:      http://localhost:8000
echo   Other computers on this network:    http://THIS-PC-IP:8000
echo   Keep this window open while playing.
echo   Press Ctrl+C here to stop the site.
echo.
timeout /t 2 /nobreak >nul
start "" http://localhost:8000
".venv\Scripts\python.exe" -m uvicorn app.main:app --host 0.0.0.0 --port 8000
echo.
echo The site has stopped. Run run.bat again to restart it.
pause
exit /b 0

rem ---------------- helpful failure messages ------------------

:stop_site
call :kill_server
echo The site has been stopped.
exit /b 0

:kill_server
rem Stops any site process listening on port 8000.
set "KILLED=0"
for /f "tokens=5" %%p in ('netstat -aon ^| findstr ":8000" ^| findstr "LISTENING"') do (
    taskkill /F /PID %%p >nul 2>&1
    set "KILLED=1"
)
if "%KILLED%"=="1" (
    echo   Stopped the running site.
    timeout /t 2 /nobreak >nul
) else (
    echo   No running site found.
)
goto :eof

:no_python
echo   Python was not found on this computer.
echo   Opening the Python download page in your browser...
start "" https://www.python.org/downloads/
echo.
echo   On the first installer screen, tick "Add python.exe to PATH".
echo   When the install finishes, close this window and run run.bat again.
echo.
pause
exit /b 1

:old_python
echo   The installed Python is too old. Version 3.11 or newer is required.
echo   Opening the Python download page in your browser...
start "" https://www.python.org/downloads/
echo   After updating, close this window and run run.bat again.
echo.
pause
exit /b 1

:venv_fail
echo   Failed to create the private Python environment.
echo   Check free disk space and that no antivirus is blocking this
echo   folder, then run run.bat again.
pause
exit /b 1

:pip_fail
echo   Failed to install the site's dependencies.
echo   Check your internet connection, then run run.bat again.
pause
exit /b 1