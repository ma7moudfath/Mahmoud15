@echo off
title Build HTTP Custom PC (.exe)
echo ============================================
echo   Building PyCustomTunnel.exe (One-File)
echo ============================================
where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python is not installed or not in PATH.
    echo Download from: https://www.python.org/downloads/
    pause
    exit /b 1
)

echo [1/3] Installing dependencies (paramiko + pyinstaller)...
pip install -r requirements.txt
if errorlevel 1 (
    echo [ERROR] Failed to install packages.
    pause
    exit /b 1
)

echo [2/3] Compiling PyCustomTunnel.exe ...
pyinstaller --noconfirm --clean --onefile --windowed ^
    --name "PyCustomTunnel" ^
    --hidden-import paramiko ^
    main.py

if errorlevel 1 (
    echo [ERROR] Build failed.
    pause
    exit /b 1
)

echo [3/3] Done!
echo Your executable is ready at: dist\PyCustomTunnel.exe
echo TIP: Put xray.exe inside a "bin" folder next to PyCustomTunnel.exe for V2Ray support.
pause
