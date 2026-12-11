@echo off
rem Ethereal Reborn - full uninstall. Removes the virtual environment.
rem Your data (database + uploaded images) is kept in data\ and uploads\.
rem To remove everything, delete this entire folder.
cd /d "%~dp0"
if exist ".venv" rmdir /s /q .venv
echo Virtual environment removed. Server fully uninstalled.
echo (Delete this folder to also remove data and uploaded images.)
pause