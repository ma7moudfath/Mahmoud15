@echo off
chcp 65001 >nul
title PyCustom Tunnel - Auto Build EXE (No Python Needed)
echo ======================================================
echo   بناء PyCustomTunnel.exe تلقائيا (بدون تثبيت يدوي)
echo ======================================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo [1/4] Python غير موجود على جهازك، جاري تثبيته تلقائيا عبر winget...
    where winget >nul 2>nul
    if errorlevel 1 (
        echo [!] winget غير متوفر على هذا الإصدار من ويندوز.
        echo جاري فتح صفحة تحميل Python الرسمية...
        start https://www.python.org/downloads/
        pause
        exit /b 1
    )
    winget install --id Python.Python.3.12 -e --source winget --accept-package-agreements --accept-source-agreements
    if errorlevel 1 (
        echo [ERROR] تعذر تثبيت Python تلقائيا.
        pause
        exit /b 1
    )
    echo.
    echo [تم تثبيت Python!] يرجى إغلاق هذه النافذة وإعادة تشغيل build_exe_auto.bat مرة أخرى.
    pause
    exit /b 0
)

echo [2/4] جاري تثبيت المكتبات (paramiko + pyinstaller)...
python -m pip install --upgrade pip >nul 2>nul
python -m pip install -r requirements.txt
if errorlevel 1 (
    echo [ERROR] فشل تثبيت المكتبات.
    pause
    exit /b 1
)

echo [3/4] جاري تحويل البرنامج إلى ملف PyCustomTunnel.exe ...
python -m PyInstaller --noconfirm --clean --onefile --windowed ^
    --name "PyCustomTunnel" ^
    --hidden-import paramiko ^
    main.py

if errorlevel 1 (
    echo [ERROR] فشل بناء ملف EXE.
    pause
    exit /b 1
)

echo [4/4] تم البناء بنجاح!
if exist "dist\PyCustomTunnel.exe" (
    mkdir "dist\bin" 2>nul
    explorer "dist"
)
echo ستجد الملف الجاهز في: dist\PyCustomTunnel.exe
pause
