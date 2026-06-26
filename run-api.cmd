@echo off
setlocal
cd /d "%~dp0"
set "PYTHONDONTWRITEBYTECODE=1"
set "PYTHONPATH=%~dp0"
if "%NOVA_AUTH_DESKTOP_DATA_DIR%"=="" set "NOVA_AUTH_DESKTOP_DATA_DIR=%LOCALAPPDATA%\NOVA-AUTH"
set "NOVA_AUTH_RUNTIME_MODE=desktop_local"
set "NOVA_AUTH_SLM_MANIFEST_PATH=%~dp0models\slm\manifest.json"
python -m uvicorn nova_auth.interfaces.http.main:app --host 127.0.0.1 --port 8765
