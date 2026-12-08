using PrivacyWindows.Core.Signatures;

namespace PrivacyWindows.Core.Analysis;

/// <summary>Bir programın bir alan adı/adresle trafiği.</summary>
public sealed class DomainUse
{
    /// <summary>Alan adı, yoksa IP.</summary>
    public required string Name { get; init; }
    /// <summary>Alan adı mı (true) yoksa yalnızca IP mi (false).</summary>
    public bool IsDomain { get; init; }
    /// <summary>Listeden sınıflandırma (yoksa null).</summary>
    public TrackerInfo? Tracker { get; init; }
    /// <summary>Gönderilen bayt.</summary>
    public long BytesOut { get; set; }
    /// <summary>Alınan bayt.</summary>
    public long BytesIn { get; set; }
    /// <summary>Görülen ilk uzak IP (ülke bakımı için).</summary>
    public string? Remote { get; set; }
    /// <summary>Sunucunun ülke kodu (GeoIP veritabanı varsa), yoksa null.</summary>
    public string? Country { get; set; }
}

/// <summary>Bir programın kamera/mikrofon/konum kullanım oturumu.</summary>
/// <param name="App">Program adı ya da yolu.</param>
/// <param name="Capability">webcam | microphone | location.</param>
/// <param name="StartUtc">Başlangıç.</param>
/// <param name="EndUtc">Bitiş; sürüyorsa null.</param>
public sealed record AccessSession(string App, string Capability, DateTime StartUtc, DateTime? EndUtc)
{
    /// <summary>Süre (sürüyorsa şu ana kadar).</summary>
    public TimeSpan Duration(DateTime nowUtc) => (EndUtc ?? nowUtc) - StartUtc;

    /// <summary>Yeteneğin Türkçe adı ("kamera").</summary>
    public string CapabilityName => PrivacyWindows.Core.Capability.CapabilityCatalog.Name(Capability);
}

/// <summary>Bir programın eriştiği temizlenmiş adres (URL) özeti.</summary>
public sealed class UrlUse
{
    /// <summary>"http", "https" ya da "?".</summary>
    public required string Scheme { get; init; }
    /// <summary>Sunucu adı/IP.</summary>
    public required string Host { get; init; }
    /// <summary>Yol (gizli görünen parçalar maskeli).</summary>
    public required string Path { get; init; }
    /// <summary>"wininet" | "winhttp".</summary>
    public string Via { get; set; } = "";
    /// <summary>İstek sayısı.</summary>
    public int Count { get; set; }
    /// <summary>Son istek.</summary>
    public DateTime LastUtc { get; set; }
    /// <summary>Sorgu parametre adları.</summary>
    public HashSet<string> QueryKeys { get; } = [];
    /// <summary>Görüntülenecek adres.</summary>
    public string Display => (Scheme == "?" ? "" : Scheme + "://") + Host + Path;
    /// <summary>Sertifika denetimi/CRL gibi altyapı isteği mi (gürültü; bulgu üretmez)?</summary>
    public bool IsCertInfrastructure =>
        Path.EndsWith(".crl", StringComparison.OrdinalIgnoreCase) || Path.EndsWith(".crt", StringComparison.OrdinalIgnoreCase)
        || Path.EndsWith(".cer", StringComparison.OrdinalIgnoreCase) || Host.StartsWith("ocsp.", StringComparison.Ordinal)
        || Host.StartsWith("crl.", StringComparison.Ordinal) || Host.StartsWith("crls.", StringComparison.Ordinal)
        || Host.StartsWith("ctldl.", StringComparison.Ordinal);
}

/// <summary>Bulgunun önemi.</summary>
public enum Severity
{
    /// <summary>Bilgi.</summary>
    Bilgi,
    /// <summary>Dikkat edilmeli.</summary>
    Dikkat,
    /// <summary>Güçlü şüphe / acil.</summary>
    Uyari
}

/// <summary>Kullanıcıya gösterilen tek bir bulgu.</summary>
/// <param name="Severity">Önem.</param>
/// <param name="Title">Kısa başlık.</param>
/// <param name="Detail">Düz Türkçe açıklama.</param>
/// <param name="Program">İlgili program (exe yolu) ya da null.</param>
/// <param name="TimeUtc">İlgili an ya da null.</param>
public sealed record Finding(Severity Severity, string Title, string Detail, string? Program, DateTime? TimeUtc);

/// <summary>Bir programın seçilen dönemdeki toplam etkinliği.</summary>
public sealed class ProgramActivity
{
    /// <summary>Exe yolu (ya da paket adı).</summary>
    public required string Image { get; init; }
    /// <summary>Dosya adı.</summary>
    public string Name => Evidence.EventSummary.ShortName(Image);
    /// <summary>İnternete (yerel ağ ve loopback hariç) gönderilen bayt.</summary>
    public long BytesOut { get; set; }
    /// <summary>İnternetten alınan bayt.</summary>
    public long BytesIn { get; set; }
    /// <summary>Ekran KİLİTLİYKEN (kullanıcı başında değilken) internete gönderilen bayt (Faraday görünümü).</summary>
    public long LockedBytesOut { get; set; }
    /// <summary>Yerel ağ/loopback trafiği (gönderilen + alınan).</summary>
    public long LocalBytes { get; set; }
    /// <summary>Ağ özet kaydı sayısı (bağlantı grubu).</summary>
    public int Flows { get; set; }
    /// <summary>Program kaç kez başlatıldı.</summary>
    public int Starts { get; set; }
    /// <summary>Hangi programlar başlattı (ad → sayı).</summary>
    public Dictionary<string, int> Parents { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Bağlandığı alan adları/adresler.</summary>
    public Dictionary<string, DomainUse> Domains { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Sorguladığı DNS adları (ad → sorgu sayısı).</summary>
    public Dictionary<string, int> DnsQueries { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Eriştiği adresler (WinINet/WinHTTP kullanıyorsa; anahtar: tam adres).</summary>
    public Dictionary<string, UrlUse> Urls { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Kamera/mikrofon/konum oturumları.</summary>
    public List<AccessSession> Access { get; } = [];
    /// <summary>En güncel imza kaydı (yoksa null).</summary>
    public ImageSignature? Signature { get; set; }
    /// <summary>Kullanıcı bu programı güvenilir olarak işaretlemiş mi (analiz sırasında doldurulur).</summary>
    public bool Trusted { get; set; }
    /// <summary>0–100 gizlilik risk skoru (analiz sonunda hesaplanır).</summary>
    public RiskScore Risk { get; set; } = new();

    /// <summary>İzleme/reklam/telemetri sınıfındaki (güncelleme hariç) farklı alan adları.</summary>
    public IEnumerable<DomainUse> TrackerDomains => Domains.Values.Where(d => d.Tracker is { IsPrivacyRelevant: true });
    /// <summary>İzleme sınıfında olup yalnızca DNS'te görülen (bağlantı kaydı olmayan) adlar.</summary>
    public IEnumerable<string> TrackerDnsOnly => DnsQueries.Keys
        .Where(n => TrackerList.Classify(n) is { IsPrivacyRelevant: true } && !Domains.ContainsKey(n));
}

/// <summary>Servis sağlığı: kalp atışlarından çıkarılan kesintiler.</summary>
public sealed class ServiceHealth
{
    /// <summary>Dönemdeki kalp atışı sayısı.</summary>
    public int Heartbeats { get; set; }
    /// <summary>Servis başlama sayısı.</summary>
    public int Starts { get; set; }
    /// <summary>Servis durma/kaldırma sayısı.</summary>
    public int Stops { get; set; }
    /// <summary>Kesinti aralıkları (izlenmeyen süre).</summary>
    public List<(DateTime FromUtc, DateTime ToUtc)> Gaps { get; } = [];
    /// <summary>"service.stop"/"service.uninstall" kayıtlarının zamanları (düzgün kapanış mı, ani kesinti mi ayırt etmek için).</summary>
    public List<DateTime> StopTimes { get; } = [];
    /// <summary>Toplam izlenmeyen süre.</summary>
    public TimeSpan Downtime => TimeSpan.FromTicks(Gaps.Sum(g => (g.ToUtc - g.FromUtc).Ticks));
    /// <summary>Şu an servis sessiz mi (son kayıt çok eski)?</summary>
    public bool SilentNow { get; set; }
    /// <summary>Son kalp atışı.</summary>
    public DateTime? LastHeartbeatUtc { get; set; }
}

/// <summary>Seçilen dönem için tüm analiz sonucu.</summary>
public sealed class ActivityReport
{
    /// <summary>Dönem başı (UTC).</summary>
    public DateTime FromUtc { get; init; }
    /// <summary>Dönem sonu (UTC).</summary>
    public DateTime ToUtc { get; init; }
    /// <summary>Programlar (anahtar: exe yolu, büyük/küçük harf duyarsız).</summary>
    public Dictionary<string, ProgramActivity> Programs { get; } = new(StringComparer.OrdinalIgnoreCase);
    /// <summary>Tüm kamera/mikrofon/konum oturumları (yeniden eskiye).</summary>
    public List<AccessSession> Access { get; } = [];
    /// <summary>Bulgular (önem sırasına göre).</summary>
    public List<Finding> Findings { get; } = [];
    /// <summary>Servis sağlığı.</summary>
    public ServiceHealth Health { get; } = new();
    /// <summary>Ekranın kilitli olduğu aralıklar (kilit hâlâ sürüyorsa bitiş DateTime.MaxValue).</summary>
    public List<(DateTime From, DateTime To)> LockedIntervals { get; } = [];
    /// <summary>İnternete giden toplam bayt.</summary>
    public long TotalOut => Programs.Values.Sum(p => p.BytesOut);
    /// <summary>İnternetten gelen toplam bayt.</summary>
    public long TotalIn => Programs.Values.Sum(p => p.BytesIn);
    /// <summary>Analiz edilen kayıt sayısı.</summary>
    public int Records { get; set; }
    /// <summary>Dönemdeki çalıştırılan program (süreç başlatma) sayısı.</summary>
    public int ProcessStarts { get; set; }
}
