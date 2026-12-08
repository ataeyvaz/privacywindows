@echo off
rem PrivacyWindows panelini (tepsi + pencere) gelistirme derlemesinden acar. Yonetici gerekmez.
rem Kurulu servis varsa onun defterini salt-okur okur; kurulu degilse "defter bulunamadi" der.
chcp 65001 >nul
cd /d "%~dp0"
set DOTNET_CLI_TELEMETRY_OPTOUT=1
dotnet build src\PrivacyWindows.Tray -v q --nologo
if %errorlevel% neq 0 (
    echo.
    echo *** DERLEME BASARISIZ - yukaridaki hatayi Claude'a yapistir ***
    pause
    exit /b 1
)
start "" dotnet "%~dp0src\PrivacyWindows.Tray\bin\Debug\net10.0-windows\PrivacyWindows.Tray.dll" --show
