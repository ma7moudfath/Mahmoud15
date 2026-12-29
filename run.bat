@echo off
title HTTP Custom PC - PyCustom Tunnel v2
python -c "import paramiko" >nul 2>nul
if errorlevel 1 (
    pip install paramiko
)
python main.py
pause
