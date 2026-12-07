@echo off
rem PrivacyWindows'u GELISTIRME modunda konsolda calistirir (kurulum yapmaz).
rem - Ayri defter: C:\ProgramData\PrivacyWindows-dev\evidence.db (kurulu servisin defterine dokunmaz)
rem - Ayri ETW oturumu, ag/DNS ozeti 1 dakikada bir yazilir
rem - Durdurmak icin bu pencerede Ctrl+C
chcp 65001 >nul

net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

cd /d "%~dp0"
rem dotnet arac telemetrisini kapat (gizlilik uygulamasi derlenirken Microsoft'a veri gitmesin)
set DOTNET_CLI_TELEMETRY_OPTOUT=1
dotnet run --project src\PrivacyWindows.Service -- --DataDir=C:\ProgramData\PrivacyWindows-dev --Instance=dev --FlushMinutes=1 --Diagnostics=true
echo.
echo Program durdu. Hata varsa yukaridaki metni Claude'a yapistir.
pause
