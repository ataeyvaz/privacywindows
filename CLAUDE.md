# PrivacyWindows — Claude Code proje kılavuzu

Bu dosya klasörün kökünde durur; Claude Code otomatik okur. Güncel durum için `surec.md`.

## Proje nedir
PrivacyDroid'in (Android, `Desktop\privacydroid`) Windows karşılığı. Bilgisayardaki
programların kamera/mikrofon/konum erişimlerini, ağ bağlantılarını, DNS sorgularını ve
süreç olaylarını **açılıştan itibaren** izler, kurcalanamaz bir kanıt defterine yazar,
kullanıcıya raporlar. Felsefe aynı: *Gözetlemeyi engelleyemiyorsan, görünür kıl.*

## Kesin kurallar (değiştirme, önce kullanıcıya sor)
1. **Veri yerelliği (ve içerik yok):** Ağ izlemede yalnızca adres/boyut/zaman; istek GÖVDESİ, başlık, sorgu değeri, parola asla toplanmaz. HTTPS'i çözmek için MITM/kök sertifika yok.
   Ayrıca: Hiçbir kullanıcı verisi bilgisayar dışına çıkmaz. Analitik, crash reporting, bulut yok. Ağ isteği eklemeden önce sor. **Tek izinli istisna (kullanıcı kararı, 2026-12-09):** Ayarlar'daki "GeoIP veritabanını güncelle" düğmesi, yalnızca kullanıcı basınca, onay penceresiyle db-ip.com'dan dosya indirir (`GeoIpUpdater`); otomatik/arka plan indirme YOK, kullanıcı verisi gönderilmez.
2. **İzleme açılışta başlar:** Ana iş Windows servisinde (LocalSystem, `start= auto`), oturum açılmasını beklemez. Arayüz (tepsi/panel) izlemenin ön koşulu değildir.
3. **Kanıt defteri yalnızca eklemelidir:** `evidence` tablosunda UPDATE yok; DELETE yalnızca `EvidenceLog.ArchiveBefore` içinde (eski kayıtlar önce sıkıştırılmış arşive taşınır, SHA-256'lı `archive.seal` kaydı zincire eklenir, ikisi tek işlemde). Her kayıt SHA-256 zinciriyle bir öncekine bağlı. Başka hiçbir yerde silme yok; arşiv dosyasını servis asla silmez.
4. **Servis durması da kanıttır:** start/stop/heartbeat kayıtları kesintisiz yazılır; heartbeat boşlukları izlenmeyen süreyi gösterir.
5. **Sistem programları da izlenir:** "Windows/Microsoft imzalı = güvenli" varsayımı yok.
6. **Pil/kaynak dostu:** Olay tabanlı (ETW, registry bildirimi) tercih et; sık polling yapma. RAM 7,9 GB — servis hafif kalmalı.
7. **Üçüncü parti telemetri SDK'sı yok.** Yeni NuGet paketi eklemeden önce gerekçeyi söyle.
8. **Şeffaf kod:** Her public tür/fonksiyon ne yaptığını anlatan Türkçe XML yorum içerir.
9. Commit yalnızca kullanıcı isterse.
10. **Yetki sınırı:** Standart kullanıcının tetikleyebileceği yetkili işlem (servis üzerinden) eklenmez; sistem ayarı değiştiren işler UAC'li ayrı komutla yapılır. Arşiv isteği tek istisnadır (yalnızca eski kaydı mühürlü arşive taşır).
11. **Ayar ≠ kayıt:** Ayarlar yalnızca neyin vurgulanacağını belirler; servis her zaman her şeyi kaydeder.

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
scripts/uninstall-service.ps1       Servis + tepsi + dosyaları kaldır (defter korunur; -DefteriSil ayrı onayla)
kur.bat / kaldir.bat                Çift tık: servisi+tepsiyi kur/güncelle · kaldır (UAC ister)
calistir.bat                        Çift tık: geliştirme modu, ayrı dev defteri, konsolda
```
src/PrivacyWindows.Tray/            WinForms tepsi simgesi + panel; defteri yalnızca EvidenceReader (salt-okur) ile açar
  Core/Evidence/EvidenceReader.cs   Salt-okur okuyucu; EventSummary.cs = Türkçe özet
  Core/Analysis/                    ActivityAnalyzer, TrackerList, ChainDetector, EventExplainer, ReportBuilder (saf mantık, testli)
  Service/Alerts/AlertMonitor.cs    Şüpheli süreç zinciri → alert.chain kaydı
  Service/Session/SessionMonitor.cs Ekran kilidi → session.lock/unlock (WTSINFOEX; bayrak ofseti 16!)
  Service/Persistence/              Kalıcılık: Run/Başlangıç/görev/servis farkı → persistence.* kayıtları
  Core/Settings/UserSettings.cs     Arayüz ayarları (kullanıcı başına JSON; servisi etkilemez)
  Core/Inventory, Core/Capability/CapabilityCatalog.cs   İzin/yazılım envanteri, yetenek adları, "duyarlı" küme
  Core/Network/GeoIpDatabase.cs     Gömülü DB-IP Lite (CC BY 4.0, Resources/geoip-v4.csv.gz) ya da kullanıcının geoip.csv'si
  Core/Network/GeoIpUpdater.cs      Yalnızca kullanıcı düğmeye basınca db-ip.com'dan indirir, doğrular, LocalAppData\geoip.csv yazar
  scripts/tray-watch-task.ps1       Tepsi gözcüsü: zamanlanmış görev (oturum açılışı + 5 dk), `--watch` ile tepsi yoksa başlatır; tray-exit.flag varsa dokunmaz
  Tray/FirewallBlocker.cs           "İnternetten kes": UAC'li güvenlik duvarı kuralı (servise yetkili kanal yok)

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
