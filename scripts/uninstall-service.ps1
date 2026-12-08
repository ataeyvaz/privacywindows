# PrivacyWindows'u kaldırır: servis, tepsi uygulaması, otomatik başlatma kaydı ve program dosyaları.
# Kanıt defteri (C:\ProgramData\PrivacyWindows) VARSAYILAN OLARAK KORUNUR — kanıt sessizce silinmez.
# Defteri de silmek için: -DefteriSil (ayrıca elle "SIL" yazarak onay istenir).
# Yönetici PowerShell'de çalıştır:
#   powershell -ExecutionPolicy Bypass -File "<proje>\scripts\uninstall-service.ps1" [-DefteriSil]
#Requires -RunAsAdministrator
param([switch]$DefteriSil)
$ErrorActionPreference = 'Stop'
$out     = 'C:\Program Files\PrivacyWindows'
$data    = Join-Path $env:ProgramData 'PrivacyWindows'
$runKey  = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'

# 1) Servis: kaldırma da kanıttır. İşaret dosyası bırak → servis durmadan önce "service.uninstall" yazar.
$svc = Get-Service PrivacyWindows -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -eq 'Running' -and (Test-Path $data)) {
        Set-Content -Path (Join-Path $data 'uninstall-requested') -Value "$env:USERDOMAIN\$env:USERNAME" -Encoding utf8
    }
    if ($svc.Status -ne 'Stopped') {
        Stop-Service PrivacyWindows
        (Get-Service PrivacyWindows).WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
    sc.exe delete PrivacyWindows | Out-Null
    "Servis kaldırıldı."
} else {
    "Servis zaten kurulu değil."
}
# Servis çalışmıyorsa işaret dosyası kullanılmadan kalmış olabilir.
Remove-Item (Join-Path $data 'uninstall-requested') -ErrorAction SilentlyContinue

# Tepsi gözcüsü önce kaldırılır (yoksa kapatılan tepsiyi yeniden başlatırdı).
Unregister-ScheduledTask -TaskName 'PrivacyWindows Tray Watch' -Confirm:$false -ErrorAction SilentlyContinue

# 2) Tepsi uygulaması: otomatik başlatmayı kaldır, açık olanları kapat (dosyalar kilitli kalmasın).
if (Get-ItemProperty $runKey -Name 'PrivacyWindowsTray' -ErrorAction SilentlyContinue) {
    Remove-ItemProperty $runKey -Name 'PrivacyWindowsTray'
    "Tepsi otomatik başlatma kaydı kaldırıldı."
}
Get-Process PrivacyWindows.Tray -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 1

# 3) Program dosyaları.
if (Test-Path $out) {
    Remove-Item $out -Recurse -Force
    "Program dosyaları silindi: $out"
}

# 4) Kanıt defteri: yalnızca açıkça istenirse ve elle onaylanırsa.
if (Test-Path $data) {
    if ($DefteriSil) {
        $size = [math]::Round(((Get-ChildItem $data -Recurse -File | Measure-Object Length -Sum).Sum) / 1MB, 1)
        Write-Host "DİKKAT: Kanıt defteri kalıcı olarak silinecek: $data ($size MB)" -ForegroundColor Yellow
        $answer = Read-Host 'Onaylamak için SIL yazın (başka bir şey = vazgeç)'
        if ($answer -ceq 'SIL') {
            Remove-Item $data -Recurse -Force
            "Kanıt defteri silindi."
        } else {
            "Vazgeçildi; kanıt defteri korundu: $data"
        }
    } else {
        "Kanıt defteri korundu: $data  (silmek için -DefteriSil)"
    }
}
"Kaldırma tamam."
