@echo off
rem PrivacyWindows'u kaldirir (servis + tepsi + program dosyalari). Cift tikla; yonetici izni ister.
rem Kanit defteri (C:\ProgramData\PrivacyWindows) KORUNUR. Defteri de silmek icin:
rem   kaldir.bat /defterisil
chcp 65001 >nul

net session >nul 2>&1
if %errorlevel% neq 0 (
    if "%~1"=="" (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    ) else (
        powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '%~1' -Verb RunAs"
    )
    exit /b
)

set EXTRA=
if /i "%~1"=="/defterisil" set EXTRA=-DefteriSil

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\uninstall-service.ps1" %EXTRA%
if %errorlevel% neq 0 (
    echo.
    echo *** KALDIRMA BASARISIZ - yukaridaki kirmizi hatayi Claude'a yapistir ***
) else (
    echo.
    echo Kaldirma tamam.
)
echo.
pause
