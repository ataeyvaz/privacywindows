# PrivacyWindows servisini kurar ya da günceller: açılışta otomatik başlar, çökerse yeniden başlatılır.
# Yönetici PowerShell'de çalıştır:
#   powershell -ExecutionPolicy Bypass -File "<proje>\scripts\install-service.ps1"
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$root    = Split-Path $PSScriptRoot -Parent
$out     = 'C:\Program Files\PrivacyWindows'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'   # dotnet aracının telemetrisini kapat
$staging = Join-Path $env:TEMP 'PrivacyWindows-publish'

# 1) Önce derle (servis çalışırken, ayrı klasöre). Hata varsa hiçbir şeye dokunmadan dur.
if (Test-Path $staging) { Remove-Item $staging -Recurse -Force }
dotnet publish "$root\src\PrivacyWindows.Service" -c Release -r win-x64 --self-contained -o $staging
if ($LASTEXITCODE -ne 0) { throw "Derleme başarısız (kod $LASTEXITCODE). Kurulu servis değiştirilmedi." }

# 2) Eski servisi durdur ve kaldır (dosyalar kilitli kalmasın). Durma kaydı deftere yazılır.
if (Get-Service PrivacyWindows -ErrorAction SilentlyContinue) {
    Stop-Service PrivacyWindows
    (Get-Service PrivacyWindows).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    sc.exe delete PrivacyWindows | Out-Null
    Start-Sleep -Seconds 2
}

# 3) Yeni dosyaları kopyala (eski sürüm artıkları kalmasın diye klasörü temizle).
if (Test-Path $out) { Remove-Item "$out\*" -Recurse -Force }
New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item "$staging\*" $out -Recurse -Force
Remove-Item $staging -Recurse -Force

# 4) Servisi kaydet. start= auto → oturum açılmadan, açılışta başlar (LocalSystem).
sc.exe create PrivacyWindows binPath= "`"$out\PrivacyWindows.Service.exe`"" start= auto DisplayName= "PrivacyWindows Monitor" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Servis oluşturulamadı (kod $LASTEXITCODE)." }
sc.exe description PrivacyWindows "Gizlilik izleme ve kanıt defteri (yalnızca yerel)." | Out-Null
# Çökerse 5 sn sonra yeniden başlat (3 deneme), sayaç 1 günde sıfırlanır.
sc.exe failure PrivacyWindows reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null

Start-Service PrivacyWindows
Get-Service PrivacyWindows
"Kurulan sürüm: " + (Get-Item "$out\PrivacyWindows.Service.dll").LastWriteTime
