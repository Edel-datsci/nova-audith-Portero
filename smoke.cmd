@echo off
setlocal
cd /d "%~dp0"
set "PYTHONDONTWRITEBYTECODE=1"
set "PYTHONPATH=%~dp0"
python "%~dp0scripts\run_desktop_package_smoke.py" --policy-source-dir "%~dp0policies" --slm-manifest "%~dp0models\slm\manifest.json" %*
