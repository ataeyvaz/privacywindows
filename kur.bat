@echo off
rem PrivacyWindows servisini kurar / gunceller. Cift tikla; yonetici izni ister.
chcp 65001 >nul

rem Yonetici degilsek kendimizi yonetici olarak yeniden baslat (UAC penceresi cikar).
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\install-service.ps1"
if %errorlevel% neq 0 (
    echo.
    echo *** KURULUM BASARISIZ - yukaridaki kirmizi hatayi Claude'a yapistir ***
) else (
    echo.
    echo Kurulum tamam.
)
echo.
pause
