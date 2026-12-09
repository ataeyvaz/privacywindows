# PrivacyWindows — süreç ve durum (2026-12-08)

Kalıcı kurallar için `CLAUDE.md`. Bu dosya: nerede kaldık, nasıl çalışıyoruz, sırada ne var.

## 0. Yol haritası (tek bakış) — toplam 17 iş, 11 bitti (kuruldu, canlı denemesi sürüyor)
**Faz 0 — Altyapı** ✅ 3/3
- [x] İskelet · [x] Kanıt defteri (hash zinciri) · [x] Açılışta başlayan servis (yeniden başlatma testi dahil)

**Faz 1 — Toplama (bilgisayar ne yapıyor?)** 🔄 5/7 ← ŞU AN BURADAYIZ
- [x] Kamera/mikrofon/konum · [x] Ağ + DNS · [x] Süreç başlat/bitir
- [x] Kısa ömürlü süreç adları (adsız kayıt %59 → %0, 2026-12-07)
- [x] RAM: özel çalışma kümesi 10,5 MB (hedef < 20) — kod gerekmedi; ⏳ ertesi gün sızıntı ölçümü
- [~] Programın imzası (kim yayımlamış?) ← **yarım: kuruldu ve çalışıyor, 3 küçük iş kaldı (bkz. §2 madde 0)**
- [ ] Oturum açılınca kullanıcı kovanının izlendiğini doğrula

**Faz 2 — Görünür kılma (kullanıcı ne görüyor?)** ✅ 3/3
- [x] Tepsi simgesi + panel (logları göster, defteri doğrula) — kod + test hazır, **kurulum ve elle deneme bekliyor**
- [x] Anlık uyarı: şüpheli zincirler (explorer → cmd → curl + powershell = ClickFix, Ofis→kabuk, tarayıcı→kabuk) — `ChainDetector` + serviste `AlertMonitor` (`alert.chain` kaydı); **servise kurulum bekliyor**
- [x] Rapor (kim kameraya baktı, kim nereye veri gönderdi): panelde Rapor sekmesi, HTML, istek üzerine (Belgelerim\PrivacyWindows\). Zamanlanmış otomatik rapor yok

**Faz 3 — Anlam çıkarma** ⏳ 0/2
- [~] Tracker/telemetri alan adı listesi ✅ (`TrackerList`, elle derlenmiş yerel liste); korelasyon motoru (olay zinciri) yalnızca süreç zinciri kadarıyla var
- [ ] Saklama/arşiv politikası (disk sınırı, zinciri mühürleyerek arşivleme)

**Faz 4 — Dağıtım** 🔄 0/2
- [~] Kaldırma betiği (`kaldir.bat`) — yazıldı, **henüz çalıştırılıp denenmedi**
- [ ] Kurulum paketi + kısa kullanım belgesi (kullanıcı şimdilik yayınlamıyor)

## 1. Neredeyiz (ayrıntı)
| İş / modül | Hedef | Yapılan | Durum |
|---|---|---|---|
| 0.1 İskelet | Çözüm, Core/Service/Tests, .NET 10 | Kuruldu, derleniyor | ✅ |
| 0.2 Kanıt defteri | SQLite + SHA-256 zinciri, kurcalama tespiti | `EvidenceLog` + 4 test | ✅ |
| 0.3 Açılışta başlama | Windows servisi, auto start, çökerse yeniden başlat | `Worker` (start/stop/heartbeat) + `install-service.ps1` | ✅ 2026-12-07 kuruldu: Running, Auto, LocalSystem, failure=restart×3; defterde start+heartbeat, zincir sağlam; `service.stop` kaydı doğrulandı. Yeniden başlatma testi geçti (defterden doğrulandı): 18:41:43 `service.stop`, açılış 18:54:13, 18:55:49 `service.start` (bootUptime 97 sn, `hives:1` → kullanıcı kovanı henüz yüklü değil, yani oturum açılmadan önce başladı) |
| 1.1 Kamera/mikrofon/konum | ConsentStore izleme | Core: `ConsentEntry`, `ConsentDiff` (start/stop/izin/silinme/catchUp/baseline) + 8 test; Service: `ConsentStoreReader`, `RegistryChangeWatcher` (RegNotifyChangeKeyValue), `CapabilityMonitor` | ✅ 2026-12-07 canlı doğrulandı: Kamera aç → 1 sn içinde `privacy.access.start` (inUse), kapat → `stop` (20,1 sn). Servis arada yeniden kurulsa da stop doğru yakalandı, tekrar kayıt yok |
| 1.2–1.4 Ağ + DNS + süreç (birleşik) | Tek ETW oturumu | Core: `ProcessTable`, `FlowAggregator`, `DnsAggregator`, `NetworkRecords` + `EvidenceLog.AppendBatch`; Service: `Etw/EtwMonitor`, `Etw/NativeProcess`. Kayıtlar: `process.start/stop` (tek tek), `net.flow` + `dns.query` (5 dk özet, alan adı eşlemeli), `monitor.etw.stats` (kayıp olay sayısı) | ✅ 21 test, dev'de canlı denendi; 2026-12-07 23:15 asıl servise kuruldu (`monitor.etw.start` + ilk `etw.stats` lostEvents 0, zincir sağlam). RAM ws ~52 MB (hedef 40 → ölçüp konuşulacak) |
| 1.4b Authenticode imza | Exe başına imzalayan + SHA-256 | `image.signature` kaydı; WinVerifyTrust + katalog (CryptCATAdmin) | 🔄 2026-12-07 kuruldu, canlı çalışıyor; MSIX düzeltmesi, ağ ve RAM kontrolü kaldı (§2 madde 0) |
| 1.5 Tepsi + panel | Logları göster, defter doğrula | Core: `EvidenceReader` (salt-okur: ReadRecent/ReadAfter/Verify/özet sayıları), `EventSummary` (Türkçe tek satır özet, uyarı kuralı); `EvidenceLog.DatabasePath` + statik `VerifyChain`; Tray (WinForms): `TrayApp` (3 sn'de bir yoklama, kalp atışı > 3 dk = kırmızı simge + balon, erişim/izin/silme/servis-durdu balonu), `MainForm` (kategori + arama süzgeci, canlı yeni kayıt, ham JSON + hash, arka planda zincir doğrulama, kapatınca tepsiye gizlenir); tek örnek mutex'i; `install-service.ps1` artık Tray'i Program Files\PrivacyWindows\Tray altına kurar + HKLM Run kaydı | 🔄 2026-12-08 48/48 test, Debug exe açılıp 6 sn çalıştı (ws 45 MB, çökme yok). Gerçek defterde göz kontrolü ve kurulum bekliyor |
| 4.0 Kaldırma | Servis + tepsi + dosyalar; defter korunur | `scripts/uninstall-service.ps1` + `kaldir.bat`: işaret dosyası → servis `service.uninstall` kaydı yazar, sonra durur; Run kaydı ve Program Files silinir; defter yalnızca `-DefteriSil` + elle "SIL" onayıyla | 🔄 yazıldı, sözdizimi doğrulandı, çalıştırılmadı |

Son commit: `b727362` (arşivleme + URL izleme; öncesi `37c8c7e` tepsi/panel, `472c74c` kaldırma) · Testler: `dotnet test PrivacyWindows.slnx` → 99/99 geçti · GitHub'a push edildi (2026-12-08)

## 1b. Panel (2026-12-08, 79/79 test) — Genel Bakış · Programlar · Olaylar · Rapor
- Core/Analysis: `ActivityAnalyzer` (program başına yükleme/indirme, alan adı sınıfı, kamera/mik. oturumları, kesinti hesabı, bulgular), `TrackerList`, `ChainDetector`, `EventExplainer` ("Ne demek?"), `ReportBuilder` (HTML). `EvidenceReader.ReadSince/LatestSignatures`.
- Tray: `OverviewPage`, `ProgramsPage` (program kartı), `EventsPage` (ham log + açıklama), `ReportPage`; analiz arka planda, 30 sn'de bir yenilenir (24 saat ≈ 10 bin kayıt ≈ 0,8 sn).
- Gerçek defterde göz kontrolü yapıldı (ekran görüntüsüyle). Bayrak `--show` paneli doğrudan açar (`dotnet ...Tray.dll --show`).
- Kesinti ayrımı: başında `service.stop` varsa "duruş süresi" (bilgi), yoksa "kapanış kaydı YOK" (dikkat; uyku/hızlı başlatma da kayıt bırakmaz).
- Mağaza (WindowsApps) paketleri "imzasız" sayılmaz (§2 madde 0a'nın analiz tarafı çözüldü; `image.signature` kaydı hâlâ `unsigned` yazıyor).
- **2026-12-08 10:29 kuruldu** (`install-service.ps1`, yönetici RunAs): servis Running/Auto, defterde `service.stop` 10:28:58 → `service.start` 10:29:09, zincir sağlam (21.595 kayıt), heartbeat sürüyor; servis özel bellek ~19 MB (hedef < 20, sınırda — izlenecek). Tray `Program Files\PrivacyWindows\Tray` + HKLM Run kaydı; elle başlatıldı (11,6 MB). 10:22 civarında da bir stop/start çifti var (kaynağı belirsiz).
- **Henüz doğrulanmadı:** `AlertMonitor` canlıda hiç `alert.chain` üretmedi (yalnızca birim testli); gerçek tetik görülmedi. Kullanıcı oturum kapat/aç ile tepsinin kendiliğinden açıldığını da doğrulamadı.
- Tuzak: panel.bat/`--show` ile açılan geliştirme tepsisi pencere kapatılınca gizlenir ama ÇALIŞMAYA DEVAM eder; kurulu tepsi tek-örnek mutex'i yüzünden sessizce kapanır (exit 0). Önce `Get-CimInstance Win32_Process` ile `PrivacyWindows.Tray.dll` ara ve kapat.

## 1c. Arşivleme + URL izleme (2026-12-08, 99/99 test, 11:20 kuruldu)
**Arşivle ve mühürle (kullanıcı onayı):** `EvidenceLog.ArchiveBefore` eski kayıtları SİLMEZ; `archive\evidence-<ilk>-<son>.zip`'e taşır (kopyalarken zinciri yeniden doğrular, bozuksa durur), zip'in SHA-256'sını `archive.seal` kaydıyla zincire yazar ve seal + satır silme TEK işlemde olur; en yeni kayıt hep kalır. `VerifyChain` artık çapa destekli: id 1'den büyük başlangıç yalnızca eşleşen mühür varsa kabul edilir (başından sessiz silme yakalanır). `ArchiveVerifier` zip SHA-256 + iç zincir + arşivler arası bağlantı + eksik arşiv denetler; "Defteri doğrula" bunu da çalıştırır.
- Tetik: `RetentionService` (serviste) — otomatik: en eski kayıt > 37 gün ise 30 günlük tam ayrıntı bırakır, defter > 500 MB ise 7 gün; 6 saatte bir bakar, açılıştan 5 dk sonra başlar. Elle: panelde "Geçmişi arşivle…" → `ProgramData\PrivacyWindows
equestsrchive-request-*.txt` (izin: Users yalnızca yeni dosya oluşturabilir, `install-service.ps1` ayarlar) → servis FileSystemWatcher ile alır, sonucu `archive.seal/skipped/error` olarak yazar, tepsi balon gösterir.
- Canlı doğrulandı: gerçek defterin kopyasında (26 bin kayıt) arşiv→zincir sağlam→arşiv denetimi sağlam; kurulu serviste normal kullanıcı isteği → `archive.skipped` (3650 gün, veri taşınmadı). **Gerçek defterde henüz arşivleme yapılmadı** (defter 2 günlük; ilk otomatik arşiv ~1 Ocak 2027'de beklenir). Arşivin kalıcı SİLİNMESİ yok (elle, yönetici).
- Gözlem: şişmenin %75'i `process.start/stop`; kalp atışı %0,5.
**URL izleme (kullanıcı onayı):** ETW'ye WinINet (olay 1007 = tam adres) ve WebIO (205 = sunucu/yol) eklendi; `UrlSanitizer` kullanıcı:parola, sorgu DEĞERLERİ, #parça, uzun rastgele yol parçalarını atar, yalnızca parametre ADLARI kalır; yerel adresler yazılmaz; içerik/gövde/başlık HİÇ toplanmaz. 5 dk özet `net.url`. Canlı denendi (http, https, WinHTTP; parola/sorgu değeri deftere girmedi).
- **Kapsam kısmi (arayüzde de yazıyor):** yalnızca WinINet/WinHTTP kullanan programlar. Chrome/Firefox, curl.exe, PowerShell 5.1 (HttpWebRequest), .NET HttpClient, Node, BITS adresleri GÖRÜNMEZ (deneyle doğrulandı). .NET HttpClient için EventSource sağlayıcısı denenmedi (olası sonraki adım).
- Yeni bulgular: komut yorumlayıcı doğrudan IP'ye gitti (uyarı), komut yorumlayıcı internetten adres istedi, çalıştırılabilir/komut dosyası adresi (şifresiz HTTP = dikkat); CRL/OCSP gürültüsü bulgu üretmez.
- **Doğrulanmadı:** `RetentionDialog` penceresinin görünümü (derlendi, ekran görüntüsü alınamadı); canlı serviste `net.url` kaydı henüz yok (kurulumdan sonra ilk 5 dk özeti beklenir; test örneğinde çalıştı).

## 1d. Tepsi çökmesi (2026-12-08 11:35) — düzeltildi 11:56
- Belirti: tepsi simgesi kendiliğinden kayboldu. Servis etkilenmedi (kesintisiz çalıştı). Olay günlüğü: `.NET Runtime` ThreadStateException (WebBrowser/STA), `PrivacyWindows.Tray.exe` APPCRASH.
- Neden: ikinci örnek ("paneli göster" sinyali) panelin oluşturulmasını thread-pool (MTA) iş parçacığına düşürüyordu (`SynchronizationContext.Current` ctor'da WinForms bağlamı değildi). Çözüm: gizli denetimin `BeginInvoke`'u; `ShowPanel` try/catch; `Application.ThreadException` + `AppDomain.UnhandledException` → `%LOCALAPPDATA%\PrivacyWindows	ray-error.log`. Yalnızca tepsi güncellendi (servise dokunulmadı); ikinci örnek yolu yeniden denendi, tepsi ayakta, panel açıldı.
- Açık: tepsi çökerse kendini yeniden başlatan bir gözcü yok (HKLM Run yalnızca oturum açılışında çalışır). İleride: zamanlanmış görev ile yeniden başlatma düşünülebilir.

## 1e. PrivacyDroid'den taşınan özellikler (2026-12-08; 126 test; 12:57'de KURULDU, commit EDİLMEDİ)
Kullanıcı kararı: tabloyu (KVKK/PDF hariç) sırayla, sonra önerilen ek işleri onaysız yap. **KVKK şablonu + PDF: daha sonra planlanacak.**
- **Risk skoru** (`RiskScore.cs`): bulgulardan türer (Uyarı +25, Dikkat +10, imza sorunu +10/+40, üst sınır 70). Programlar listesinde sütun, kartta nedenler, genel bakışta "en yüksek risk" kartı.
- **Gece + kilitli oturum kuralı:** `AnalysisOptions`; `SessionMonitor` (serviste, 10 sn'de bir WTS kilit durumu → `session.lock/unlock`, yalnızca değişimde yazar). Kilitliyken duyarlı yetenek = UYARI; gece = Dikkat. Yalnızca **duyarlı** yetenekler (`CapabilityCatalog.Sensitive`: kamera, mikrofon, konum, ekran yakalama, bildirim okuma) kural ve balon üretir.
  - **TUZAK (düzeltildi):** `WTSINFOEX` veri bölümü 8 bayta hizalı: SessionId ofset 8, SessionState 12, **SessionFlags 16** (1 = açık, 0 = kilitli). İlk sürüm 12'yi okuyup yanlış "kilitli" yazdı (defter id 45518, 12:46); servis başlangıcında son `session.*` kaydıyla gerçek durumu karşılaştırıp düzeltici `session.unlock` (`correction:true`, id 48017) yazar — bu mantık kalıcıdır (kilitliyken yeniden başlama da doğru işlenir).
- **Ayarlar:** `UserSettings` (%LOCALAPPDATA%\PrivacyWindows\settings.json, yalnızca arayüz; servis her şeyi kaydetmeye devam eder), `SettingsDialog`, bildirim süzgeci, tepsi menüsü + panelde "Ayarlar…".
- **Günlük özet balonu** (`DailySummary`; ayarlı saatte günde bir, son 24 saat).
- **Envanter sekmesi** (`SystemInventory`, `CapabilityCatalog`): ConsentStore'daki tüm yetenekler × program izinleri + kurulu yazılımlar (salt-okur).
- **İmza değişimi** (`ActivityAnalyzer.SignatureChanges`, `EvidenceReader.ReadAllSignatureEvents`): imza sahibi değişti / geçerli imza bozuldu = UYARI; imzasız dosya değişti = Dikkat; aynı imzacı güncellemesi ve PrivacyWindows'un kendi güncellemesi = Bilgi.
- **Zaman çizelgesi sekmesi** (`TimelinePage`, son 24 saat; gece/kilit/kesinti zeminleri). Görsel olarak doğrulanmadı (ekran görüntüsü alınamıyor).
- **Çapraz uygulama analizi:** aynı izleme sahibine ≥3 program konuşursa bulgu (≥5 ve reklam/analitik/sosyal izleme = Dikkat; yalnızca telemetri = Bilgi).
- **Davranış profili:** `EvidenceReader.ProcessStartHours` (SQL toplama; 14 gün; UTC saat sayaçları) → alışık olmadığı saatte sensör erişimi = Dikkat (≥20 başlatma geçmişi gerekir). Gerçek defterde 52 ms.
- **GeoIP:** `GeoIpDatabase` yalnızca kullanıcının koyduğu `ProgramData\PrivacyWindows\geoip.csv` ya da %LOCALAPPDATA% altındaki dosyayı okur (başlangıç,bitiş,ÜLKE; IPv4) — program internetten indirmez. Ayarlarda izlenecek ülke kodları. **Dosya henüz yok → özellik kapalı.**
- **Faraday görünümü:** ekran kilitliyken gönderilen bayt (`LockedBytesOut`): ≥512 KB Bilgi dökümü, program başına ≥20 MB Dikkat.
- **İnternetten kes düğmesi** (`FirewallBlocker`): UAC'li `New-NetFirewallRule` (servise yetkili kanal AÇILMADI; standart kullanıcı güvenlik duvarını değiştiremesin). Windows klasörü ve PrivacyWindows engellenemez. Kural adı "PrivacyWindows Engel - <yol>". Defter kaydı yazmaz. **Canlı denenmedi** (gerçek bir programı kesmek istemedik).
- **Ek izin türleri:** `CapabilityCatalog.Monitored` (18 yetenek: dosya kütüphaneleri, kişiler, takvim, e-posta, ekran yakalama, bluetooth, usb…) gerçek zamanlı izleniyor. Duyarlı olmayanlar yalnızca kayıt/envanter/olay listesinde; balon ve gece/kilit kuralı yok. **Defter büyümesini izle** (dosya kütüphanesi erişimleri sık olabilir).
- **Kalıcılık izleme** (`PersistenceMonitor`/`PersistenceScanner`/`PersistenceModel`): Run/RunOnce, Başlangıç klasörleri, zamanlanmış görevler, otomatik servis/sürücüler. Olay tabanlı (RegNotify + FileSystemWatcher, 3 sn debounce, 10 dk güvenlik taraması); görüntü `ProgramData\PrivacyWindows\persistence.json`; ilk görüntü `persistence.baseline` (503 girdi), sonra `persistence.added/changed/removed`. Hedef Temp/AppData/ProgramData/Public'te ya da komut yorumlayıcıysa UYARI; Windows'un kendi görevi/servisi Bilgi; diğerleri Dikkat. Tepsi balonu (ayarlardan kapatılır).
- **Gömülü SDK tespiti** (`SdkScanner`): program klasöründe bilinen analitik/çökme raporu kütüphaneleri dosya adından (içerik okunmaz); program kartında.
- Canlı doğrulama (12:57 kurulumu): zincir sağlam (48.325 kayıt, 1 sn); 24 saatlik analiz 0,85 sn; tepsi açıldı, hata günlüğü boş; servis ~30 MB özel bellek.
- **Doğrulanmadı / açık:** yeni sekmelerin (Zaman çizelgesi, Envanter) ve Ayarlar penceresinin görünümü; kilit/açma balonunun canlı tetiği; `net.url` canlı servisten hâlâ az (5 kayıt/12 dk).

## 1f. Güvenilir işareti, izin penceresi, çalışmayan programlar (2026-12-08 13:37; 129 test; yalnızca tepsi güncellendi, servise dokunulmadı)
Tetik: kullanıcı Eagle Office uygulamalarını (EaglePDF, EagleViewer, Tabcel; Sözcük) listede görmek istedi — izleme sorunu yoktu (EagleViewer denemesi deftere düştü), programlar hiç çalışmadığı/izin kullanmadığı için listede yoktu.
- **Çalışmayan kurulu programlar:** `SystemInventory.FindExecutables` (kurulum klasörü + bir alt düzey, unins* atlanır) → Programlar listesinde gri "çalışmadı" satırları (onay kutusuyla gizlenebilir).
- **Güvenilir işareti** (`UserSettings.TrustedPrograms`, Programlar sekmesinde düğme): bulgular Bilgi'ye iner ("(güvenilir)" ön eki), balon çıkmaz, risk skoru etkilenmez; **kayıt ve program kartı tam sürer**. İstisna: imza sahibi değişimi, geçersiz imza, imzadan sonra değişmiş dosya yine UYARI.
- **İzin penceresi** (`AccessDialog`): duyarlı bir erişim balonuna tıklayınca açılır: yoksay / güvenilir işaretle / programı kapat / (Mağaza uygulamasıysa) izni kapat / Windows gizlilik ayarını aç / Programlar sekmesinde göster. Hiçbir işlem sessiz değil.
- **Program kartında "Windows izinleri"** (ConsentStore, program yoluyla eşleşen kayıtlar) + **Envanter'de "Seçili izni kapat/aç"** (`PermissionTools.SetPackagedPermission`, yalnızca Mağaza uygulamaları; HKCU, yönetici gerekmez).
- **Sınır (Windows'tan gelir):** klasik masaüstü programları için program bazlı izin YOK, tek genel anahtar var; onlar için yalnızca "programı kapat" ve "ayarı aç" sunulur. Paketli izni kapatma canlı denenmedi (gerçek bir uygulamanın izni değiştirilmedi).
- Doğrulanmadı: bu pencerelerin görünümü (ekran görüntüsü yok).

## 1g. İzleyici listesi genişletildi + alan adı engeli (2026-12-08; 129 test; yalnızca tepsi)
- Gerçek defterdeki (30 gün) sınıflandırılamayan alanlara bakıldı; telemetri/reklam olanlar (Microsoft exp/ecs/activity/dds, Defender bulut, arc.msn, GitKraken, Lenovo, ab.chatgpt, Datadog browser-intake, PerimeterX) ile yaygın üretici alanları (Apple, Baidu, Alibaba, ByteDance, Yandex Metrika) `TrackerList`e eklendi. api.anthropic.com, whatsapp, github vb. kasıtlı olarak eklenmedi (izleyici değil).
- **Alan adı engeli** (`HostsBlocker`, `DomainBlockDialog`, Programlar sekmesi düğmesi): hosts dosyasında "# PrivacyWindows BEGIN/END" bölümü; engelli ad 0.0.0.0 ve :: adresine gider; UAC'li ayrı PowerShell (kural 10), ad listesi katı regex'ten geçer, -EncodedCommand. Güncelleme kategorisi engellenemez. Okuma yönetici istemez; geri alma = işareti kaldırıp uygula.
- **Sınırlar:** hosts yalnızca tam adı eşler (alt alan adı ayrı eklenir); DoH/gömülü IP kullanan program aşar; Defender bulut koruması (wdcp) engellenirse koruma zayıflar. Betik geçici hosts kopyasında doğrulandı (idempotent); gerçek UAC akışı ve pencere görünümü denenmedi.

## 1h. Yardım menüsü + Ayarlar penceresi düzeltmesi (2026-12-08)
- `HelpDialog` ("Nasıl yapılır" + "Hakkında"): panelde "Yardım" düğmesi, tepsi menüsünde "Yardım". Yalnızca gösterim. Yeni özellik eklenince bu metinler de güncellenmeli.
- Ayarlar penceresi: içerik sığmıyordu → yükseklik ekrana göre (en çok 660), panel AutoScroll, etiket genişlikleri daraltıldı. Görsel doğrulama yapılamadı; kullanıcı baksın.

## 1i. Kalıcılık gürültüsü + imza (2026-12-08; 130 test)
- Bulgu: "Kalıcılık DEĞİŞTİ (task): SvcRestartTask" = Windows'un kendi görevi (Microsoft\Windows\SoftwareProtectionPlatform, yazar Microsoft); Windows görev dosyasını kendisi yeniden yazınca damga değişiyordu. Düzeltme: `PersistenceDiff.IsRoutineWindowsTaskRewrite` — Microsoft\Windows\ altındaki görevde yalnız damga değişir, hedef aynı ve kullanıcı-yazılabilir/betik değilse bildirilmez. Hedef değişirse ya da başka görevse hâlâ bildirilir.
- **Düzeltme yalnızca servis güncellenince etkili olur** (mantık Core'da, servis çalıştırır). Tepsi güncellendi (Hakkında'ya imza: "Claude usta & Ata", ataeyvaz@gmail.com — kullanıcı istedi).

## 1j. Tepsi gözcüsü (2026-12-08; canlı denendi)
- **Sorun:** tepsi (WinForms) çökerse ya da Windows kapatırsa kullanıcı fark etmiyordu (izleme servisi etkilenmez ama arayüz kaybolur).
- **Çözüm:** `scripts/tray-watch-task.ps1` → zamanlanmış görev "PrivacyWindows Tray Watch": oturum açılışında başlar, 5 dakikada bir `PrivacyWindows.Tray.exe --watch` çalıştırır; Kullanıcılar grubu, etkileşimli, düşük yetki. `install-service.ps1` kaydeder (kurulum sırasında geçici kaldırıp sonda yeniden kaydeder), `uninstall-service.ps1` kaldırır.
- **`--watch` davranışı:** tepsi zaten çalışıyorsa sessizce çıkar (panel AÇMAZ); `tray-exit.flag` varsa (kullanıcı "Tepsiden çık" dedi) başlatmaz; yoksa tepsiyi başlatır ve tray-error.log'a "Gözcü: tepsi çalışmıyordu…" bilgi satırı yazar. Normal (elle/Run anahtarı) başlatma bilerek-çıkış işaretini siler.
- **Canlı test:** çökme taklidi → görev tepsiyi başlattı; çalışırken ikinci tetik → tek örnek; işaret varken → başlatmadı; işaret silinince → başlattı. "Tepsiden çık" menü tıklaması elle denenmedi (kod tek satır).
- Sınır: en fazla ~5 dk gecikme; 5 dk'lık süreç başlatma maliyeti ihmal edilebilir (kural 6).

## 1k. Gömülü GeoIP + "GeoIP güncelle" düğmesi (2026-12-09; 132 test)
- **Gömülü veri:** DB-IP "IP to Country Lite" (Aralık 2026, **CC BY 4.0 → atıf zorunlu**, Hakkında'da gösterilir) yalnızca IPv4, 366.755 aralık, `Core/Resources/geoip-v4.csv.gz` (2,3 MB) gömülü kaynak. Kullanıcının `geoip.csv`'si (ProgramData ya da LocalAppData) varsa o önceliklidir. Yükleme ~1,7 sn (tek sefer, Lazy), bellek ~5 MB.
- **Güncelle düğmesi** (Ayarlar): onay penceresi nelerin gideceğini açıkça yazar → `GeoIpUpdater.UpdateAsync`: önce bu ay sonra geçen ay dosyası (`download.db-ip.com`, HTTPS, yönlendirme kapalı, 40 MB sınırı, 90 sn), doğrulama (≥100 bin aralık, 8.8.8.8=US), ancak sonra `%LOCALAPPDATA%\PrivacyWindows\geoip.csv` yazılır (atomik); hata olursa mevcut veri aynen kalır. Otomatik güncelleme YOK. Genel "PrivacyWindows" istemci adı dışında kimlik bilgisi gönderilmez. **CLAUDE.md kural 1'e tek istisna olarak işlendi.**
- Gerçek veride (2 gün): ABD 4977, Kanada 374, Romanya 352, Türkiye 290, **Güney Afrika 286 (Microsoft Store alan adları)**, Hollanda, Fransa, **Almanya 179**; Kazakistan yok. Güney Afrika örneği CDN/anycast sınırını gösterir: ülke, sunucunun gerçek yeri olmayabilir. IPv6 (983 akış) ülkesiz kalır; IPv6 desteği yok.
- Doğrulanmadı: düğmeye canlı basılıp indirme (URL ve biçim curl ile doğrulandı, mantık birim testli, uçtan uca tıklama yok).

## 2. Sıradaki işler (öncelik sırasıyla)
0. **İmza doğrulama — kaldığımız yer (2026-12-07 23:55).** Kod yazıldı, 43/43 test, servise kuruldu (23:48:55), canlı: 113 exe → 105 valid, 8 unsigned, 22 katalog imzalı, hepsinde SHA-256; ETW kayıp 0. Commit `1985881`, push edildi.
   - Yapılanlar: Core `Signatures/ImageSignature.cs` (ImageSignature kaydı, `SignatureStatus.Classify`, `SignatureCatalog`); `EvidenceLog.ReadByKind` + `ix_evidence_kind` indeksi; `ProcessTable.LiveImages`; Service `Signatures/AuthenticodeVerifier.cs` (WinVerifyTrust, gömülü → katalog SHA256/SHA1; iptal denetimi kapalı, yalnızca önbellek), `Signatures/SignatureMonitor.cs` (düşük öncelikli iş parçacığı, yol başına bir kez, boyut/zaman değişirse yeniden, dosya yoksa `missing`), EtwMonitor süreç başlangıcında + açılış anlık görüntüsünde kuyruğa ekler; `tests/SignatureTests.cs`.
   - a) **MSIX yanlış "unsigned":** WhatsApp, WidgetService gibi `\WindowsApps\` exe'leri imzayı pakette taşır. Plan (kod henüz yazılmadı): unsigned + WindowsApps yolu → durum `package`, yayımcı `AppxManifest.xml` Identity@Publisher CN'den; Core'a `PackageInfo.PackageRoot/PublisherFromManifest` + test.
   - b) **İnternete çıkmadığını doğrula:** yeni servisin ilk 5 dk özetinden sonra `net.flow` içinde kaynak `PrivacyWindows.Service.exe` olmamalı (23:55'te henüz özet yazılmamıştı).
   - c) **RAM:** imza işinden sonra özel ws 15,7 / private 19,6 MB (önce 10,5 / 14,2). Hedef < 20 MB sınırda; ilk 113 dosyalık patlamadan sonra düşüyor mu ölç. Düşmüyorsa: hash akış tamponu küçült / doğrulama sonrası GC.
   - Diğer imzasızlar gerçek: PostgreSQL, Qualcomm qcmtusvc, Teneke, scoop git shim, kendi servisimiz (kod imzalama sertifikası Faz 4'te konuşulacak).
   - Bitince: yol haritasında imza [x], 9/16.
1. RAM sızıntı kontrolü: 2026-12-08'de özel çalışma kümesi ve private bytes'ı tekrar ölç (23:40 başlangıç: 10,5 / 14,2 MB). Saatlerce büyüyorsa sızıntı ara.
2. Oturum açıldıktan sonra kullanıcı kovanının izlenmeye alındığını doğrula (açılışta `hives:1`; kovan 5 dk taramada eklenmeli ama bunu gösteren kayıt yok → kovan eklenince `monitor.capability.hive` gibi bir kayıt düşünülebilir).
3. **Tepsi + panel + uyarı izleyicisi: kur ve dene.** `kur.bat` (servis yeniden kurulur, Tray eklenir) → tepsi simgesi çıkıyor mu, panel olayları gösteriyor mu, kamera açınca balon geliyor mu, "Defteri doğrula" sağlam diyor mu. Sonra `kaldir.bat` ayrı denenmeli (defter KORUNUR; ardından `kur.bat` ile geri kurulur — arada izleme kesintisi olur, `service.uninstall`/`stop`/`start` kaydı kanıt olarak kalır).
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

- 2026-12-08: Saklama = "arşivle ve mühürle" (silme yok); otomatik + elle; 30 gün tam ayrıntı. Süreç kayıtları özetlenmez (zincir analizi için tam kalır). Arşiv silme servis tarafından asla yapılmaz.
- 2026-12-08: URL izleme: yalnızca adres yolu (sorgu değerleri/parola/gövde yok). HTTPS trafiğinin içi okunmaz; MITM/kök sertifika kurulumu reddedildi (güvenliği zayıflatır).
- 2026-12-08: Alan adı sınıflandırma listesi internetten indirilmez; elle derlenmiş yerel `TrackerList` (kullanıcı onayı). "Listede yok" = "güvenli" değil. Şüpheli zincir tespiti komut satırı olmadan yalnızca kim-kimi-başlattı bilgisine dayanır → bulgular "şüphe"dir; servis `alert.chain` yazar (kanıt defterinde kalır), tepsi balon gösterir.
- 2026-12-08: Kaldırma da kanıttır: betik işaret dosyası (`ProgramData/PrivacyWindows/uninstall-requested`) bırakır, servis durmadan önce `service.uninstall` yazar. Kanıt defteri kaldırmada varsayılan KORUNUR; silmek ayrı bayrak + elle onay.
- 2026-12-08: Tepsi defteri servisle konuşmadan doğrudan salt-okur SQLite (WAL) ile okur; named pipe gerekmedi (3 sn yoklama hafif). Servis sağlığı kalp atışından çıkarılır. Yeni NuGet paketi yok. Tepsi kapatma = gizle; gerçek çıkış tepsi menüsünden (izleme sürer). Tepsi HKLM Run ile oturumda açılır.
- 2026-12-08: Kullanıcı şimdilik yayınlamayacak, kendisi kullanacak. Kod imzalama (kendi exe'mizi imzalamak) ve dağıtım paketi sonraya. Disk büyümesi ölçüldü: ~1.000 kayıt/saat, ~8 MB/gün (~3 GB/yıl) → saklama politikası acil değil.

## 5. Açık sorular / bekleyenler
- Tepsi DB'yi nasıl okur: 2026-12-07 normal kullanıcı `mode=ro` ile okuyabildi (servis çalışırken, -shm mevcut). Servis kapalıyken denenmedi; canlı olay için named pipe yine düşünülecek.
- Log saklama süresi / disk sınırı ve arşivleme politikası.

## 5b. KARAR BEKLİYOR: HTTPS içeriğini görme (Fiddler/mitmproxy/Charles benzeri) — 2026-12-08
**İstek (kullanıcı):** "Benim bilgisayarım, benim verim; ne çekildiğini görmek hakkım." Yasal sorun yok (kendi makinesi); asıl engel `CLAUDE.md` kural 1 (MITM/kök sertifika yok). Kural değişecekse kullanıcı karar verir. **Kod yazılmadı, kural değişmedi.**

**Bu araçlar nasıl çalışır:** yerel vekil (proxy) + Windows'a kurulan kendi kök sertifikaları; her siteye anında sahte sertifika üretip şifreyi vekilde çözer, içeriği gösterir, yeniden şifreler.

**Gerçekçi sınırlar**
- Sertifika sabitleyen (pinning) programlar reddeder (WhatsApp, bankacılık vb.); Fiddler/Charles de orada çalışmaz.
- HTTP/3 (QUIC) vekili atlar → UDP 443 kesilmeli.
- Python/Node/Java/Firefox Windows sertifika deposunu kullanmaz; her biri için ayrı ayar.
- Kök sertifikanın özel anahtarı çalınırsa tüm HTTPS trafiği okunabilir → azaltma: yalnızca kullanıcı deposunda güven, dışa aktarılamaz anahtar, süre sınırı, oturum bitince sertifikayı kaldırma.
- Gövde parola/token/çerez içerir: kurcalanamaz deftere YAZILMAMALI; defterde yalnızca özet (boyut/hash), içerik ayrı, kısa ömürlü (istenirse şifreli) dosyada.
- Kendi vekilimizi yazmak büyük iş (HTTP/1.1, HTTP/2, WebSocket); hazır kütüphane (örn. Titanium.Web.Proxy) yeni NuGet demektir → kural 7 gereği gerekçe + onay.

**Seçenekler**
- A) Denetim oturumu (öneri): seçilen program için süreli yerel vekil + geçici kullanıcı-düzeyi sertifika; oturum bitince kaldırılır; içerik ayrı dosyada, defterde yalnızca özet.
- B) mitmproxy/Fiddler köprüsü: kuruluysa panelden "bu programı onunla başlat" + sertifika kurulum yardımı; kendi vekil yok, bağımlılık dışarıdan.
- C) Şimdilik yapma: kural 1 aynen; mevcut URL (net.url) / alan adı / boyut izleme ile devam.
- Önerilmez: her zaman açık, tüm trafiği çözen gözetim (risk büyük, pinning'de kırılır, yavaşlatır).

**Not:** İş yerinde/başkasının verisi olan makinede (örn. müşteri verisi) içerik yakalamak ayrıca hukuki değerlendirme ister.

## 5c. Atlanan / yarım kalan işler — tek yerde toplu liste (2026-12-08)
1. ~~Servis güncellenmedi~~ **YAPILDI (2026-12-08 22:35, install-service.ps1):** kalıcılık gürültü düzeltmesi servise girdi; defter 77.717 kayıt, zincir sağlam, kalp atışı sürüyor, tepsi açık. Bir sonraki Windows görev yeniden yazımında SvcRestartTask uyarısı gelmemeli (henüz tekrarı gözlenmedi).
2. ~~Commit/push bekliyor~~ **YAPILDI (bu tur).**
3. **Görsel doğrulama yok:** Zaman çizelgesi, Envanter, Ayarlar, AccessDialog, DomainBlockDialog, Yardım pencereleri; ekran görüntüsü alınamadığı için yalnızca derleme/test/hatasız açılış doğrulandı. Gerçek UAC akışları (İnternetten kes, alan adı engeli) ve paketli izin kapatma canlı denenmedi.
4. **KVKK başvuru şablonu + PDF rapor:** kullanıcı "daha sonra planlayarak" dedi.
5. ~~Tepsi gözcüsü~~ **YAPILDI (1j).**
6. ~~GeoIP~~ **YAPILDI (1k):** gömülü veri + güncelle düğmesi. IPv6 ülke eşleme yok. net.url canlıda az.
7. **Bölüm 2'deki eski işler:** MSIX yanlış "unsigned" (a), servisin internete çıkmadığının doğrulanması (b), RAM ölçümü (c, 1), kullanıcı kovanı kaydı (2); kod imzalama sertifikası Faz 4.
8. **Yeni izin türleri defteri büyütebilir** (izlenecek); izleyici listesi kapsamlı değil (eksik: Dell/HP/Intel/Logitech telemetrisi, OneDrive/Teams/Office gömülü servisleri vb.).
9. **Yardım metinleri** yeni özellik eklendikçe güncellenmeli.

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
