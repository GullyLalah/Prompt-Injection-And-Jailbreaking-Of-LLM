@echo off
REM Windows launcher.   run.bat          -> web app on http://127.0.0.1:8000
REM                      run.bat desktop  -> desktop window
cd /d "%~dp0"
if not exist venv python -m venv venv
call venv\Scripts\activate
python -m pip install --upgrade pip
python -c "import torch" 2>nul || pip install torch==2.4.1 --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt
if /I "%1"=="desktop" (
  pip install -r requirements-desktop.txt
  python desktop.py
) else (
  start "" http://127.0.0.1:8000
  uvicorn main:app --port 8000
)
