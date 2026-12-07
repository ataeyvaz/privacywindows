# PrivacyWindows — süreç ve durum (2026-12-07)

Kalıcı kurallar için `CLAUDE.md`. Bu dosya: nerede kaldık, nasıl çalışıyoruz, sırada ne var.

## 1. Neredeyiz
| İş / modül | Hedef | Yapılan | Durum |
|---|---|---|---|
| 0.1 İskelet | Çözüm, Core/Service/Tests, .NET 10 | Kuruldu, derleniyor | ✅ |
| 0.2 Kanıt defteri | SQLite + SHA-256 zinciri, kurcalama tespiti | `EvidenceLog` + 4 test | ✅ |
| 0.3 Açılışta başlama | Windows servisi, auto start, çökerse yeniden başlat | `Worker` (start/stop/heartbeat) + `install-service.ps1` | ✅ 2026-12-07 kuruldu: Running, Auto, LocalSystem, failure=restart×3; defterde start+heartbeat, zincir sağlam; `service.stop` kaydı doğrulandı. ⏳ bilgisayarı yeniden başlatma denenmedi |
| 1.1 Kamera/mikrofon/konum | ConsentStore izleme | Core: `ConsentEntry`, `ConsentDiff` (start/stop/izin/silinme/catchUp/baseline) + 8 test; Service: `ConsentStoreReader`, `RegistryChangeWatcher` (RegNotifyChangeKeyValue), `CapabilityMonitor` | ✅ 2026-12-07 canlı doğrulandı: Kamera aç → 1 sn içinde `privacy.access.start` (inUse), kapat → `stop` (20,1 sn). Servis arada yeniden kurulsa da stop doğru yakalandı, tekrar kayıt yok |
| 1.2 Ağ (PID bazlı bayt) | ETW Kernel-Network | — | ⏳ |
| 1.3 DNS (PID bazlı) | ETW DNS-Client | — | ⏳ |
| 1.4 Süreç olayları | ETW Kernel-Process + imza | — | ⏳ |
| 1.5 Tepsi + panel | Logları göster, defter doğrula | — | ⏳ |

Son commit: — · Testler: `dotnet test PrivacyWindows.slnx` → 13/13 geçti

## 2. Sıradaki işler (öncelik sırasıyla)
1. Bilgisayarı yeniden başlat → oturum açmadan önceki `service.start` ve önceki oturumun `service.stop` kaydını kontrol et.
2. 1.1 Kamera/mikrofon/konum izleyici (ConsentStore registry bildirimi).
3. 1.2–1.3 ETW ağ + DNS (paket: `Microsoft.Diagnostics.Tracing.TraceEvent` — eklemeden önce kullanıcıya söyle).
4. 1.4 Süreç olayları.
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
- 2026-12-07: RAM hedefi: servis boşta < 40 MB. Service csproj'de Workstation GC, ConcurrentGC kapalı, InvariantGlobalization. Ölçümler 2026-12-07: iskelet ws 38,8 / private 10 MB; +yetenek izleyici ws 41,8 / private 11,8 MB (ws'nin çoğu paylaşılan runtime sayfaları). İlk ETW modülünden sonra tekrar ölçülecek; aşarsa Native AOT (TraceEvent uyumu doğrulanmalı) konuşulur.

## 5. Açık sorular / bekleyenler
- Tepsi DB'yi nasıl okur: 2026-12-07 normal kullanıcı `mode=ro` ile okuyabildi (servis çalışırken, -shm mevcut). Servis kapalıyken denenmedi; canlı olay için named pipe yine düşünülecek.
- Log saklama süresi / disk sınırı ve arşivleme politikası.

## 6. Araçlar ve komutlar
| Ne | Komut / yer |
|---|---|
| Derle | `dotnet build PrivacyWindows.slnx` |
| Test | `dotnet test PrivacyWindows.slnx` |
| Servisi kur / güncelle | `kur.bat` çift tıkla (yönetici izni ister); altında `scripts/install-service.ps1` |
| Servis durumu | `Get-Service PrivacyWindows` |
| Veri | `C:\ProgramData\PrivacyWindows\evidence.db` |

## 7. Bilinen sorunlar ve tuzaklar
- Windows ConsentStore Start değerini erişim anında yazıyor (canlı doğrulandı, ~1 sn) → CLAUDE.md'deki "kapanışta güncellenebilir" endişesi kamera için geçersiz.
- Kurulum çıktısındaki "Kurulan sürüm" derleme saatini gösterir (Copy-Item zamanı korur); kod değişmediyse eski saat görünür, hata değildir.
- Geçiş anı: 17:33'te WhatsApp mikrofon kullanımı eski sürüm çalışırken oldu, defterde yok (tek seferlik).
- 2026-12-07 düzeltildi: eski betik servisi durdurmadan yayınlıyordu → dll'ler kilitli, servis eski sürümle açılıyordu (sessiz hata). Yeni betik: önce geçici klasöre derle, sonra durdur, kopyala, başlat; sonunda kurulan dll saatini yazar.
- ConsentStore yalnızca *son* kullanımı tutar; servis kapalıyken bir program birden çok kez kullandıysa yalnızca sonuncusu görülür.
- Windows'un Start/Stop'u erişim anında mı yazdığı canlı denenecek (CLAUDE.md "Bilinen sınırlar").
- Servis kullanıcı kovanlarında açık tutamaç tutar; oturum kapanırken profil boşaltmayı geciktirebilir (Olay 1530). 5 dk içinde bırakılır; sorun görülürse bildirim tetiklenince hemen bırakmaya geçilecek.
- Kurulum betiği yönetici ister; VS Code terminali yönetici değil. Tek satır, yönetici PS: `powershell -ExecutionPolicy Bypass -File "C:\Users\Ata\Desktop\privacywindows\scripts\install-service.ps1"`
- NuGet 11.x paketleri .NET 10 Worker şablonuyla NU1605 sürüm düşürme hatası verir → 10.0.x kullan.
