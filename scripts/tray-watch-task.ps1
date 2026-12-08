# Tepsi gözcüsü: oturum açılınca ve her 5 dakikada tepsi uygulaması çalışmıyorsa sessizce başlatır (çökmeye karşı).
# Kullanıcı "Tepsiden çık" derse (tray-exit.flag) gözcü tepsiyi yeniden BAŞLATMAZ. İzleme servisi bundan bağımsızdır.
# Yönetici PowerShell'de çalıştır: kaydet = varsayılan, kaldır = -Remove
param([switch]$Remove)
#Requires -RunAsAdministrator
$ErrorActionPreference = 'Stop'
$name = 'PrivacyWindows Tray Watch'
$exe  = 'C:\Program Files\PrivacyWindows\Tray\PrivacyWindows.Tray.exe'

if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) { Unregister-ScheduledTask -TaskName $name -Confirm:$false }
if ($Remove) { 'Gözcü görevi kaldırıldı.'; return }

$action    = New-ScheduledTaskAction -Execute $exe -Argument '--watch'
$logon     = New-ScheduledTaskTrigger -AtLogOn
$repeat    = New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 5)
$logon.Repetition = $repeat.Repetition          # oturum açılışından itibaren 5 dakikada bir, süresiz
# Yalnızca "Kullanıcılar" grubu, etkileşimli oturum, düşük yetki: tepsi masaüstünde görünür, yönetici gerekmez.
$principal = New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited
$settings  = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
             -ExecutionTimeLimit (New-TimeSpan -Hours 0) -StartWhenAvailable
Register-ScheduledTask -TaskName $name -Action $action -Trigger $logon -Principal $principal -Settings $settings `
    -Description 'PrivacyWindows tepsi uygulaması çalışmıyorsa başlatır (bilerek kapatıldıysa dokunmaz).' | Out-Null
"Gözcü görevi kaydedildi: $name"
