# PrivacyWindows — Claude Code proje kılavuzu

Bu dosya klasörün kökünde durur; Claude Code otomatik okur. Güncel durum için `surec.md`.

## Proje nedir
PrivacyDroid'in (Android, `Desktop\privacydroid`) Windows karşılığı. Bilgisayardaki
programların kamera/mikrofon/konum erişimlerini, ağ bağlantılarını, DNS sorgularını ve
süreç olaylarını **açılıştan itibaren** izler, kurcalanamaz bir kanıt defterine yazar,
kullanıcıya raporlar. Felsefe aynı: *Gözetlemeyi engelleyemiyorsan, görünür kıl.*

## Kesin kurallar (değiştirme, önce kullanıcıya sor)
1. **Veri yerelliği:** Hiçbir kullanıcı verisi bilgisayar dışına çıkmaz. Analitik, crash reporting, bulut yok. Ağ isteği eklemeden önce sor.
2. **İzleme açılışta başlar:** Ana iş Windows servisinde (LocalSystem, `start= auto`), oturum açılmasını beklemez. Arayüz (tepsi/panel) izlemenin ön koşulu değildir.
3. **Kanıt defteri yalnızca eklemelidir:** `evidence` tablosunda UPDATE/DELETE yok. Her kayıt SHA-256 zinciriyle bir öncekine bağlı. Saklama/temizlik gerekirse arşivleyip zinciri mühürle, sessizce silme.
4. **Servis durması da kanıttır:** start/stop/heartbeat kayıtları kesintisiz yazılır; heartbeat boşlukları izlenmeyen süreyi gösterir.
5. **Sistem programları da izlenir:** "Windows/Microsoft imzalı = güvenli" varsayımı yok.
6. **Pil/kaynak dostu:** Olay tabanlı (ETW, registry bildirimi) tercih et; sık polling yapma. RAM 7,9 GB — servis hafif kalmalı.
7. **Üçüncü parti telemetri SDK'sı yok.** Yeni NuGet paketi eklemeden önce gerekçeyi söyle.
8. **Şeffaf kod:** Her public tür/fonksiyon ne yaptığını anlatan Türkçe XML yorum içerir.
9. Commit yalnızca kullanıcı isterse.

## Dosya yapısı
```
PrivacyWindows.slnx                 Çözüm
src/PrivacyWindows.Core/            Platformdan bağımsız mantık: kanıt defteri, modeller, korelasyon
  Evidence/EvidenceLog.cs           SQLite + hash zinciri, Verify()
src/PrivacyWindows.Service/         Windows servisi (Worker SDK), izleme modülleri buraya
  Program.cs                        Servis kaydı, DI, veri yolu C:\ProgramData\PrivacyWindows
  Worker.cs                         start/stop/heartbeat
  Capability/                       ConsentStore okuyucu + kayıt bildirimi (kamera/mik/konum)
  Etw/                              Tek ETW oturumu: süreç, ağ, DNS
tests/PrivacyWindows.Tests/         xUnit testleri
scripts/install-service.ps1         Yayınla + servisi kur (yönetici)
kur.bat                             Çift tık: servisi kur/güncelle (UAC ister)
calistir.bat                        Çift tık: geliştirme modu, ayrı dev defteri, konsolda
```
Planlanan: `src/PrivacyWindows.Tray/` (tepsi + panel, servisin DB'sini salt-okur açar).

## Teknoloji ve kısıtlar
- .NET 10 (LTS), C#. Paketler **10.0.x** hattında tutulur (11.x ile Hosting sürüm çakışması çıkıyor).
- Microsoft.Data.Sqlite (WAL, synchronous=FULL), Microsoft.Extensions.Hosting.WindowsServices.
- Veri: `C:\ProgramData\PrivacyWindows\evidence.db`.

### Veri kaynakları (Android karşılıkları)
| Android | Windows |
|---|---|
| AppOps (kamera/mik/konum) | `HKLM/HKU\...\CapabilityAccessManager\ConsentStore\{webcam,microphone,location}` — LastUsedTimeStart/Stop (FILETIME), paketli ve `NonPackaged` exe'ler |
| NetworkStats | ETW `Microsoft-Windows-Kernel-Network` (PID bazlı bayt), `GetExtendedTcpTable` |
| VPN DNS | ETW `Microsoft-Windows-DNS-Client` (PID bazlı sorgu) |
| PackageManager | ETW `Microsoft-Windows-Kernel-Process`, Authenticode imza, kurulu programlar |

## Test ve çalıştırma
- `dotnet build PrivacyWindows.slnx`
- `dotnet test PrivacyWindows.slnx`
- Geliştirme (konsol): `dotnet run --project src/PrivacyWindows.Service` (ProgramData'ya yazmak için yönetici gerekebilir)
- Kurulum: yönetici PowerShell → `.\scripts\install-service.ps1`

## Bilinen sınırlar
- ETW kernel sağlayıcıları yönetici/LocalSystem ister — servis bu yüzden LocalSystem.
- CapabilityAccessManager kayıtları erişim anında değil kapanışta güncellenebilir; anlık tespit için registry değişim bildirimi + ETW birlikte kullanılacak (doğrulanacak).
