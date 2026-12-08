# PrivacyWindows servisini kurar ya da günceller: açılışta otomatik başlar, çökerse yeniden başlatılır.
# Yönetici PowerShell'de çalıştır:
#   powershell -ExecutionPolicy Bypass -File "<proje>\scripts\install-service.ps1"
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$root    = Split-Path $PSScriptRoot -Parent
$out     = 'C:\Program Files\PrivacyWindows'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'   # dotnet aracının telemetrisini kapat
$staging = Join-Path $env:TEMP 'PrivacyWindows-publish'
$stagingTray = Join-Path $env:TEMP 'PrivacyWindows-publish-tray'
$runKey  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'

# 1) Önce derle (servis çalışırken, ayrı klasöre). Hata varsa hiçbir şeye dokunmadan dur.
if (Test-Path $staging) { Remove-Item $staging -Recurse -Force }
dotnet publish "$root\src\PrivacyWindows.Service" -c Release -r win-x64 --self-contained -o $staging
if ($LASTEXITCODE -ne 0) { throw "Derleme başarısız (kod $LASTEXITCODE). Kurulu servis değiştirilmedi." }

if (Test-Path $stagingTray) { Remove-Item $stagingTray -Recurse -Force }
dotnet publish "$root\src\PrivacyWindows.Tray" -c Release -r win-x64 --self-contained -o $stagingTray
if ($LASTEXITCODE -ne 0) { throw "Tepsi uygulaması derlenemedi (kod $LASTEXITCODE). Kurulu servis değiştirilmedi." }

# Gözcü geçici kaldırılır: tepsi kapatılıp dosyalar değişirken yeniden başlatıp kilitlemesin (sonda yeniden kaydedilir).
Unregister-ScheduledTask -TaskName 'PrivacyWindows Tray Watch' -Confirm:$false -ErrorAction SilentlyContinue

# 2) Eski servisi durdur ve kaldır (dosyalar kilitli kalmasın). Durma kaydı deftere yazılır.
if (Get-Service PrivacyWindows -ErrorAction SilentlyContinue) {
    Stop-Service PrivacyWindows
    (Get-Service PrivacyWindows).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    sc.exe delete PrivacyWindows | Out-Null
    Start-Sleep -Seconds 2
}

Get-Process PrivacyWindows.Tray -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 1

# 3) Yeni dosyaları kopyala (eski sürüm artıkları kalmasın diye klasörü temizle).
if (Test-Path $out) { Remove-Item "$out\*" -Recurse -Force }
New-Item -ItemType Directory -Force $out | Out-Null
Copy-Item "$staging\*" $out -Recurse -Force
Remove-Item $staging -Recurse -Force
# Tepsi uygulaması alt klasörde (servis dosyalarıyla karışmasın); açık örnek dosyaları kilitler, önce kapat.
Get-Process PrivacyWindows.Tray -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 1
New-Item -ItemType Directory -Force "$out\Tray" | Out-Null
Copy-Item "$stagingTray\*" "$out\Tray" -Recurse -Force
Remove-Item $stagingTray -Recurse -Force
# Her kullanıcı oturum açınca tepsi başlasın (izleme buna bağlı değil; servis zaten çalışır).
Set-ItemProperty $runKey -Name 'PrivacyWindowsTray' -Value "`"$out\Tray\PrivacyWindows.Tray.exe`""

# Tepsi gözcüsü: tepsi çökerse en geç 5 dakikada yeniden başlatır (bilerek kapatıldıysa dokunmaz).
& "$PSScriptRoot	ray-watch-task.ps1"

# 4) Servisi kaydet. start= auto → oturum açılmadan, açılışta başlar (LocalSystem).
sc.exe create PrivacyWindows binPath= "`"$out\PrivacyWindows.Service.exe`"" start= auto DisplayName= "PrivacyWindows Monitor" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Servis oluşturulamadı (kod $LASTEXITCODE)." }
sc.exe description PrivacyWindows "Gizlilik izleme ve kanıt defteri (yalnızca yerel)." | Out-Null
# Çökerse 5 sn sonra yeniden başlat (3 deneme), sayaç 1 günde sıfırlanır.
sc.exe failure PrivacyWindows reset= 86400 actions= restart/5000/restart/5000/restart/5000 | Out-Null

# Arayüz → servis istek klasörü: normal kullanıcılar yalnızca YENİ dosya bırakabilir (okuma/silme yok).
$data = Join-Path $env:ProgramData 'PrivacyWindows'
New-Item -ItemType Directory -Force "$data\requests" | Out-Null
icacls "$data\requests" /grant "*S-1-5-32-545:(OI)(CI)(W)" | Out-Null

Start-Service PrivacyWindows
Get-Service PrivacyWindows
"Kurulan sürüm: " + (Get-Item "$out\PrivacyWindows.Service.dll").LastWriteTime
