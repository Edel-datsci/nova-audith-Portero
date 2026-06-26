@echo off
setlocal
cd /d "%~dp0"
set "PYTHONDONTWRITEBYTECODE=1"
set "PYTHONPATH=%~dp0"
python "%~dp0scripts\verify_desktop_distribution.py" --dist "%~dp0." %*
