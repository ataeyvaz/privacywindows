# PrivacyWindows — süreç ve durum (2026-12-07)

Kalıcı kurallar için `CLAUDE.md`. Bu dosya: nerede kaldık, nasıl çalışıyoruz, sırada ne var.

## 0. Yol haritası (tek bakış) — toplam 16 iş, 8 bitti (~%50)
**Faz 0 — Altyapı** ✅ 3/3
- [x] İskelet · [x] Kanıt defteri (hash zinciri) · [x] Açılışta başlayan servis (yeniden başlatma testi dahil)

**Faz 1 — Toplama (bilgisayar ne yapıyor?)** 🔄 5/7 ← ŞU AN BURADAYIZ
- [x] Kamera/mikrofon/konum · [x] Ağ + DNS · [x] Süreç başlat/bitir
- [x] Kısa ömürlü süreç adları (adsız kayıt %59 → %0, 2026-12-07)
- [x] RAM: özel çalışma kümesi 10,5 MB (hedef < 20) — kod gerekmedi; ⏳ ertesi gün sızıntı ölçümü
- [~] Programın imzası (kim yayımlamış?) ← **yarım: kuruldu ve çalışıyor, 3 küçük iş kaldı (bkz. §2 madde 0)**
- [ ] Oturum açılınca kullanıcı kovanının izlendiğini doğrula

**Faz 2 — Görünür kılma (kullanıcı ne görüyor?)** ⏳ 0/3
- [ ] Tepsi simgesi + panel (logları göster, defteri doğrula)
- [ ] Anlık uyarı: şüpheli zincirler (ör. explorer → cmd → curl → gizli powershell = ClickFix)
- [ ] Günlük/haftalık rapor (kim kameraya baktı, kim nereye veri gönderdi)

**Faz 3 — Anlam çıkarma** ⏳ 0/2
- [ ] Korelasyon motoru (Android'deki olay zinciri) + tracker/telemetri alan adı listesi
- [ ] Saklama/arşiv politikası (disk sınırı, zinciri mühürleyerek arşivleme)

**Faz 4 — Dağıtım** ⏳ 0/1
- [ ] Kurulum paketi (tek tık kurulum/kaldırma) + kısa kullanım belgesi

## 1. Neredeyiz (ayrıntı)
| İş / modül | Hedef | Yapılan | Durum |
|---|---|---|---|
| 0.1 İskelet | Çözüm, Core/Service/Tests, .NET 10 | Kuruldu, derleniyor | ✅ |
| 0.2 Kanıt defteri | SQLite + SHA-256 zinciri, kurcalama tespiti | `EvidenceLog` + 4 test | ✅ |
| 0.3 Açılışta başlama | Windows servisi, auto start, çökerse yeniden başlat | `Worker` (start/stop/heartbeat) + `install-service.ps1` | ✅ 2026-12-07 kuruldu: Running, Auto, LocalSystem, failure=restart×3; defterde start+heartbeat, zincir sağlam; `service.stop` kaydı doğrulandı. Yeniden başlatma testi geçti (defterden doğrulandı): 18:41:43 `service.stop`, açılış 18:54:13, 18:55:49 `service.start` (bootUptime 97 sn, `hives:1` → kullanıcı kovanı henüz yüklü değil, yani oturum açılmadan önce başladı) |
| 1.1 Kamera/mikrofon/konum | ConsentStore izleme | Core: `ConsentEntry`, `ConsentDiff` (start/stop/izin/silinme/catchUp/baseline) + 8 test; Service: `ConsentStoreReader`, `RegistryChangeWatcher` (RegNotifyChangeKeyValue), `CapabilityMonitor` | ✅ 2026-12-07 canlı doğrulandı: Kamera aç → 1 sn içinde `privacy.access.start` (inUse), kapat → `stop` (20,1 sn). Servis arada yeniden kurulsa da stop doğru yakalandı, tekrar kayıt yok |
| 1.2–1.4 Ağ + DNS + süreç (birleşik) | Tek ETW oturumu | Core: `ProcessTable`, `FlowAggregator`, `DnsAggregator`, `NetworkRecords` + `EvidenceLog.AppendBatch`; Service: `Etw/EtwMonitor`, `Etw/NativeProcess`. Kayıtlar: `process.start/stop` (tek tek), `net.flow` + `dns.query` (5 dk özet, alan adı eşlemeli), `monitor.etw.stats` (kayıp olay sayısı) | ✅ 21 test, dev'de canlı denendi; 2026-12-07 23:15 asıl servise kuruldu (`monitor.etw.start` + ilk `etw.stats` lostEvents 0, zincir sağlam). RAM ws ~52 MB (hedef 40 → ölçüp konuşulacak) |
| 1.4b Authenticode imza | Exe başına imzalayan + SHA-256 | `image.signature` kaydı; WinVerifyTrust + katalog (CryptCATAdmin) | 🔄 2026-12-07 kuruldu, canlı çalışıyor; MSIX düzeltmesi, ağ ve RAM kontrolü kaldı (§2 madde 0) |
| 1.5 Tepsi + panel | Logları göster, defter doğrula | — | ⏳ |

Son commit: `0173043` (kısa ömürlü süreç adları), GitHub'a push edildi · imza doğrulama kodu commit edilmedi · Testler: `dotnet test PrivacyWindows.slnx` → 43/43 geçti

## 2. Sıradaki işler (öncelik sırasıyla)
0. **İmza doğrulama — kaldığımız yer (2026-12-07 23:55).** Kod yazıldı, 43/43 test, servise kuruldu (23:48:55), canlı: 113 exe → 105 valid, 8 unsigned, 22 katalog imzalı, hepsinde SHA-256; ETW kayıp 0. **Commit edilmedi.**
   - Yapılanlar: Core `Signatures/ImageSignature.cs` (ImageSignature kaydı, `SignatureStatus.Classify`, `SignatureCatalog`); `EvidenceLog.ReadByKind` + `ix_evidence_kind` indeksi; `ProcessTable.LiveImages`; Service `Signatures/AuthenticodeVerifier.cs` (WinVerifyTrust, gömülü → katalog SHA256/SHA1; iptal denetimi kapalı, yalnızca önbellek), `Signatures/SignatureMonitor.cs` (düşük öncelikli iş parçacığı, yol başına bir kez, boyut/zaman değişirse yeniden, dosya yoksa `missing`), EtwMonitor süreç başlangıcında + açılış anlık görüntüsünde kuyruğa ekler; `tests/SignatureTests.cs`.
   - a) **MSIX yanlış "unsigned":** WhatsApp, WidgetService gibi `\WindowsApps\` exe'leri imzayı pakette taşır. Plan (kod henüz yazılmadı): unsigned + WindowsApps yolu → durum `package`, yayımcı `AppxManifest.xml` Identity@Publisher CN'den; Core'a `PackageInfo.PackageRoot/PublisherFromManifest` + test.
   - b) **İnternete çıkmadığını doğrula:** yeni servisin ilk 5 dk özetinden sonra `net.flow` içinde kaynak `PrivacyWindows.Service.exe` olmamalı (23:55'te henüz özet yazılmamıştı).
   - c) **RAM:** imza işinden sonra özel ws 15,7 / private 19,6 MB (önce 10,5 / 14,2). Hedef < 20 MB sınırda; ilk 113 dosyalık patlamadan sonra düşüyor mu ölç. Düşmüyorsa: hash akış tamponu küçült / doğrulama sonrası GC.
   - Diğer imzasızlar gerçek: PostgreSQL, Qualcomm qcmtusvc, Teneke, scoop git shim, kendi servisimiz (kod imzalama sertifikası Faz 4'te konuşulacak).
   - Bitince: yol haritasında imza [x], 9/16.
1. RAM sızıntı kontrolü: 2026-12-08'de özel çalışma kümesi ve private bytes'ı tekrar ölç (23:40 başlangıç: 10,5 / 14,2 MB). Saatlerce büyüyorsa sızıntı ara.
2. Oturum açıldıktan sonra kullanıcı kovanının izlenmeye alındığını doğrula (açılışta `hives:1`; kovan 5 dk taramada eklenmeli ama bunu gösteren kayıt yok → kovan eklenince `monitor.capability.hive` gibi bir kayıt düşünülebilir).
5. 1.5 Tepsi + panel.
6. Faz 2: korelasyon motoru (Android'deki olay zinciri mantığı), tracker listesi, rapor.

## 3. Çalışma sistemi (her adımda)
1. Yeni API/kaynak: yönetici gerekir mi, kaynak tüketimi ne? Önce bak.
2. Core'a mantık + test, Service'e bağlama.
3. `dotnet test PrivacyWindows.slnx`.
4. Bu dosyayı güncelle.
5. Commit — yalnızca kullanıcı isterse.

## 4. Kararlar (tarihli)
- 2026-12-07: Windows sürümü ayrı klasör/depo: `Desktop\privacywindows`, GitHub `ataeyvaz/privacywindows`.
- 2026-12-07: C# / .NET 10; izleme Windows servisinde (açılışta, oturum öncesi), arayüz ayrı süreç.
- 2026-12-07: Loglar yalnızca eklemeli, hash zincirli SQLite defter (kanıt niteliği).
- 2026-12-07: Arayüz WinForms (tepsi + panel), kullanıcı onayladı.
- 2026-12-07: Service projesi `net10.0-windows` (Registry/WinForms API'leri); Core platformdan bağımsız kalır.
- 2026-12-07: Yetenek izleme: kayıt bildirimi + 5 dk güvenlik taraması; kapanan oturumun görüntüsü bellekte tutulur (tekrar girişte sahte "start" yazılmaz); servis kapalıyken olanlar açılışta `catchUp:true` ile yazılır.
- 2026-12-07: Fazlar birleştirilebilir (kullanıcı: hızlı ilerleme). 1.2–1.4 tek ETW oturumunda yapıldı.
- 2026-12-07: `Microsoft.Diagnostics.Tracing.TraceEvent` 4.0.2 eklendi (kullanıcı onayı). Bağımlılığı NETCore.Client yalnızca yerel IPC; telemetri yok.
- 2026-12-07: Ağ/DNS paket başına deftere yazılmaz; program+uzak adres bazında 5 dk özet. Loopback yalnızca sayılır. ETW tamponu 4 MB; kayıp olay `monitor.etw.stats.lostEvents`.
- 2026-12-07: Defter başına tek yazar (Global mutex, yol hash'i); geliştirme `--DataDir/--Instance=dev` ile ayrı defter + ayrı ETW oturumu.
- 2026-12-07: RAM hedefi: servis boşta < 40 MB. Service csproj'de Workstation GC, ConcurrentGC kapalı, InvariantGlobalization. Ölçümler 2026-12-07: iskelet ws 38,8 / private 10 MB; +yetenek izleyici ws 41,8 / private 11,8 MB (ws'nin çoğu paylaşılan runtime sayfaları). İlk ETW modülünden sonra tekrar ölçülecek; aşarsa Native AOT (TraceEvent uyumu doğrulanmalı) konuşulur.

- 2026-12-07: RAM hedefi değişti (kullanıcı onayı): ölçü **özel çalışma kümesi < 20 MB** (Görev Yöneticisi'ndeki toplam ws değil; onun ~40 MB'ı paylaşılan DLL sayfaları). ETW'li Release: ws 50,2 / özel ws 10,5 / private bytes 14,2 MB. Native AOT gereksiz.

- 2026-12-07: İmza doğrulama ayrı kayıt türü `image.signature` (kaynak = exe yolu), süreç kaydına gömülmez; yol başına bir kez, boyut/zaman değişince yeniden. İnternet yok (WTD_REVOKE_NONE + WTD_CACHE_ONLY_URL_RETRIEVAL). 512 MB üstü dosyanın SHA-256'sı alınmaz.
- 2026-12-07: Yönetici gerektiren kurulum Claude tarafından `scratchpad\kur-yonetici.ps1` ile `Start-Process -Verb RunAs` üzerinden yapılıyor; çıktı `kur.log`'a yazılır. UAC kullanıcıya sorulmadan geçebiliyor (23:48 kurulumunda kullanıcı pencere görmedi).

## 5. Açık sorular / bekleyenler
- Tepsi DB'yi nasıl okur: 2026-12-07 normal kullanıcı `mode=ro` ile okuyabildi (servis çalışırken, -shm mevcut). Servis kapalıyken denenmedi; canlı olay için named pipe yine düşünülecek.
- Log saklama süresi / disk sınırı ve arşivleme politikası.

## 6. Araçlar ve komutlar
| Ne | Komut / yer |
|---|---|
| Derle | `dotnet build PrivacyWindows.slnx` |
| Test | `dotnet test PrivacyWindows.slnx` |
| Geliştirme çalıştırma | `calistir.bat` çift tıkla (yönetici; ayrı dev defteri `C:\ProgramData\PrivacyWindows-dev`, özet 1 dk; Ctrl+C ile dur) |
| Servisi kur / güncelle | `kur.bat` çift tıkla (yönetici izni ister); altında `scripts/install-service.ps1` |
| Servis durumu | `Get-Service PrivacyWindows` |
| Veri | `C:\ProgramData\PrivacyWindows\evidence.db` |

## 6b. Olay kaydı: 2026-12-07 sahte Cloudflare (ClickFix) zararlısı
- 18:26:57 kullanıcı sahte "robot değilim" sayfasının panoya koyduğu komutu çalıştırdı: explorer → cmd → curl `62.133.61.29` → `%TEMP%\Z136.ps1` (SHA-256 `a1534e73392254f41b7dc74cad75597a4e5482a2bd5c3c3834d6399c66c82e34`) → gizli powershell.
- Betik (statik çözüldü, çalıştırılmadı): sahte "CloudTrust/Cloudflare" WPF penceresi + `http://62.133.61.29/yrjrs/tsrj.bba` AES-CBC şifreli shellcode'u indirip bellekte çalıştırma (VirtualAlloc/CreateThread).
- İndirme arayüz iş parçacığını kilitledi → Windows 18:27:49 AppHang, 18:27:57 süreci kapattı (0xCFFFFFFF). İndirme 18:27:55'te bitti; shellcode en fazla ~2 sn.
- Dev defterde (ETW, 18:30:44'e kadar) powershell'den giden veri yalnızca HTTP istekleri (76–85 B); başka bilinmeyen hedefe akış yok. Kalıcılık izi yok, Defender + Çevrimdışı tarama temiz. 18:30:44 sonrası ağ kaydı yok (asıl servis o sırada ETW'siz).
- Yapılan: Z136.ps1 + munlq.txt silindi (kullanıcı onayı); güvenlik duvarı `Engel - ClickFix zararli sunucu 62.133.61.29` (giriş+çıkış). Kullanıcıya başka cihazdan şifre değişimi önerildi.
- Ders: (a) izleme kesintisiz olmalı — asıl servis ETW'li kuruldu; (b) kısa ömürlü süreç adı eksikliği giderilmeli; (c) ileride: `explorer → cmd/powershell → curl/indir → gizli powershell` zinciri için uyarı (Faz 2 korelasyon).

## 7. Bilinen sorunlar ve tuzaklar
- 2026-12-07 düzeltildi: TraceEvent, Kernel-Process ProcessStart v3'ü MandatoryLabel (SID) alanında ayrıştırmayı bırakıyor → ImageName/PackageFullName hiç gelmiyordu; asıl serviste süreç kayıtlarının %59'u `pid:…` idi. Çözüm: `Core/Processes/ProcessStartPayload` ham veriden okur (manifest düzeni, PID+SID doğrulamalı); yedekler QueryFullProcessImageName ve Stop olayının ImageName'i. Okunamayanlar `monitor.etw.stats.imageParseFailures`. Canlı: %0 adsız (`cmd`/`where`/`whoami` dahil).
- 2026-12-07 ETW ilk canlı deneme (dev, 6 dk): 764 kayıt, zincir sağlam, lostEvents 0, parseErrors 0. DNS gerçek programa atfediliyor (Code.exe, claude.exe, chrome.exe — svchost değil). Düzeltilenler: (a) Kernel-Network portları ağ bayt sırasında (47873=443), (b) UDP alımında uzak taraf saddr/sport, (c) process.start ImageName boş geldi → yedek `QueryFullProcessImageName`; kök neden `--Diagnostics=true` ile `monitor.etw.schema` kaydından bakılacak.
- Chrome "Güvenli DNS" (DoH, burada OpenDNS 146.112.41.2) açıkken Chrome'un alan adları DNS-Client'ta görünmez; akışlar IP olarak kalır. Kullanıcı isterse Chrome ayarından kapatabilir; aksi halde SNI/başka yöntem gerekir (ağ isteği yok, araştırılacak).
- İlk denemede görülen telemetri: claude.exe → datadoghq.com, VS Code eklentisi → otel.cline.bot, dotnet CLI → dc.services.visualstudio.com (calistir.bat/kur betiğinde DOTNET_CLI_TELEMETRY_OPTOUT=1 eklendi).
- RAM (dev, Debug, ETW dahil): ws 51,8 / private 15,2 MB. Release kurulumunda yeniden ölçülecek.
- Windows ConsentStore Start değerini erişim anında yazıyor (canlı doğrulandı, ~1 sn) → CLAUDE.md'deki "kapanışta güncellenebilir" endişesi kamera için geçersiz.
- Kurulum çıktısındaki "Kurulan sürüm" derleme saatini gösterir (Copy-Item zamanı korur); kod değişmediyse eski saat görünür, hata değildir.
- Geçiş anı: 17:33'te WhatsApp mikrofon kullanımı eski sürüm çalışırken oldu, defterde yok (tek seferlik).
- 2026-12-07 düzeltildi: eski betik servisi durdurmadan yayınlıyordu → dll'ler kilitli, servis eski sürümle açılıyordu (sessiz hata). Yeni betik: önce geçici klasöre derle, sonra durdur, kopyala, başlat; sonunda kurulan dll saatini yazar.
- ConsentStore yalnızca *son* kullanımı tutar; servis kapalıyken bir program birden çok kez kullandıysa yalnızca sonuncusu görülür.
- Windows'un Start/Stop'u erişim anında mı yazdığı canlı denenecek (CLAUDE.md "Bilinen sınırlar").
- Servis kullanıcı kovanlarında açık tutamaç tutar; oturum kapanırken profil boşaltmayı geciktirebilir (Olay 1530). 5 dk içinde bırakılır; sorun görülürse bildirim tetiklenince hemen bırakmaya geçilecek.
- Kurulum betiği yönetici ister; VS Code terminali yönetici değil. Tek satır, yönetici PS: `powershell -ExecutionPolicy Bypass -File "C:\Users\Ata\Desktop\privacywindows\scripts\install-service.ps1"`
- NuGet 11.x paketleri .NET 10 Worker şablonuyla NU1605 sürüm düşürme hatası verir → 10.0.x kullan.
