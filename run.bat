@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [netprobe] Creating isolated virtual environment in .venv...
    python -m venv .venv || exit /b 1
)

".venv\Scripts\python.exe" -c "import hashlib,pathlib,sys,textual,rich; h=hashlib.sha256(pathlib.Path('requirements.txt').read_bytes()).hexdigest().lower(); s=pathlib.Path('.venv/.deps_installed'); sys.exit(0 if s.exists() and s.read_text().strip().lower()==h else 1)" >nul 2>&1
if errorlevel 1 (
    ".venv\Scripts\python.exe" -m pip --version >nul 2>&1 || ".venv\Scripts\python.exe" -m ensurepip --upgrade || exit /b 1
    echo [netprobe] Installing dependencies from requirements.txt...
    ".venv\Scripts\python.exe" -m pip install -r requirements.txt || exit /b 1
    ".venv\Scripts\python.exe" -c "import hashlib,pathlib; pathlib.Path('.venv/.deps_installed').write_text(hashlib.sha256(pathlib.Path('requirements.txt').read_bytes()).hexdigest().lower())"
)

".venv\Scripts\python.exe" -m netprobe %*
exit /b %errorlevel%
