#!/usr/bin/env bash
# Linux / macOS launcher.   ./run.sh          -> web app on http://127.0.0.1:8000
#                           ./run.sh desktop  -> desktop window
set -e
cd "$(dirname "$0")"
[ -d venv ] || python3 -m venv venv
source venv/bin/activate
pip install --upgrade pip
python -c "import torch" 2>/dev/null || pip install torch==2.4.1 --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt
if [ "$1" = "desktop" ]; then
  pip install -r requirements-desktop.txt
  python desktop.py
else
  python -c "import webbrowser,threading;threading.Timer(4,lambda:webbrowser.open('http://127.0.0.1:8000')).start()"
  uvicorn main:app --port 8000
fi
