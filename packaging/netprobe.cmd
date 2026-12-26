@echo off
setlocal EnableExtensions

rem Resolve Netprobe installation root dynamically (parent of bin\, or script dir if portable)
set "SCRIPT_DIR=%~dp0"
if "%SCRIPT_DIR:~-1%"=="\" set "SCRIPT_DIR=%SCRIPT_DIR:~0,-1%"
set "APP_ROOT=%SCRIPT_DIR%"
if exist "%SCRIPT_DIR%\..\runtime\python.exe" (
    for %%I in ("%SCRIPT_DIR%\..") do set "APP_ROOT=%%~fI"
)

if not exist "%APP_ROOT%\runtime\python.exe" (
    echo [netprobe] ERROR: Embedded runtime not found at "%APP_ROOT%\runtime\python.exe" 1>&2
    exit /b 1
)

rem Never modify python3xx._pth or any file inside runtime\.
rem Inject APP_ROOT and site-packages via PYTHONPATH + a minimal inline bootstrap
rem so the official PSF Python Embeddable signature and SHA-256 remain intact.
if defined PYTHONPATH (
    set "PYTHONPATH=%APP_ROOT%;%APP_ROOT%\site-packages;%PYTHONPATH%"
) else (
    set "PYTHONPATH=%APP_ROOT%;%APP_ROOT%\site-packages"
)

rem Ensure UTF-8 I/O on Windows consoles/pipes (box-drawing & Unicode glyphs)
set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

"%APP_ROOT%\runtime\python.exe" -c "import os,runpy,sys; [sys.path.insert(0,p) for p in reversed(os.environ.get('PYTHONPATH','').split(os.pathsep)) if p and p not in sys.path]; sys.argv=['netprobe',*sys.argv[1:]]; runpy.run_module('netprobe',run_name='__main__',alter_sys=True)" %*
exit /b %ERRORLEVEL%
