using System.Text.Json;
using PrivacyWindows.Core.Analysis;

namespace PrivacyWindows.Core.Settings;

/// <summary>
/// Kullanıcının arayüz ayarları (gece saatleri, bildirimler, günlük özet). Kullanıcı başına, yerel bir JSON dosyasında
/// durur (%LOCALAPPDATA%\PrivacyWindows\settings.json). İzleme servisi bu ayarlardan etkilenmez: servis her zaman her şeyi
/// kaydeder; ayarlar yalnızca neyin vurgulanacağını ve hangi bildirimlerin gösterileceğini belirler.
/// Hiçbir ayar bilgisayardan dışarı gönderilmez.
/// </summary>
public sealed class UserSettings
{
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true };

    /// <summary>Gece kuralı açık mı.</summary>
    public bool NightRuleEnabled { get; set; } = true;
    /// <summary>Gece başlangıç saati (yerel, 0–23).</summary>
    public int NightStartHour { get; set; } = 0;
    /// <summary>Gece bitiş saati (yerel, 0–23).</summary>
    public int NightEndHour { get; set; } = 6;
    /// <summary>Kilitli oturumda kamera/mikrofon/konum kuralı açık mı.</summary>
    public bool LockedRuleEnabled { get; set; } = true;

    /// <summary>İzlenecek ülke kodları, virgülle (ör. "CN,RU"); boş = yalnızca ülke bilgisi gösterilir. GeoIP dosyası gerekir.</summary>
    public string WatchCountries { get; set; } = "";

    /// <summary>Kamera/mikrofon/konum erişimi başlayınca balon göster.</summary>
    public bool NotifyAccess { get; set; } = true;
    /// <summary>Şüpheli süreç zinciri (alert.*) balonu.</summary>
    public bool NotifyAlerts { get; set; } = true;
    /// <summary>Yeni/değişen başlangıç girdisi, görev, servis (kalıcılık) balonu.</summary>
    public bool NotifyPersistence { get; set; } = true;
    /// <summary>Servis durdu/kaldırıldı balonu.</summary>
    public bool NotifyService { get; set; } = true;
    /// <summary>Arşivleme sonucu balonu.</summary>
    public bool NotifyArchive { get; set; } = true;
    /// <summary>Yalnızca gece ya da kilitliyken olan erişimlerde balon göster (gündüz erişimlerinde sessiz kal).</summary>
    public bool NotifyAccessOnlyWhenSuspicious { get; set; } = false;

    /// <summary>Günlük özet balonu açık mı.</summary>
    public bool DailySummaryEnabled { get; set; } = true;
    /// <summary>Günlük özetin gösterileceği yerel saat (0–23).</summary>
    public int DailySummaryHour { get; set; } = 9;
    /// <summary>Son günlük özetin gösterildiği yerel tarih (yyyy-MM-dd); aynı gün ikinci kez gösterilmez.</summary>
    public string? LastSummaryDate { get; set; }

    /// <summary>Güvenilir işaretlenen programların exe yolları.</summary>
    public List<string> TrustedPrograms { get; set; } = [];

    /// <summary>Program güvenilir işaretli mi (yol büyük/küçük harf duyarsız).</summary>
    public bool IsTrusted(string path) => TrustedPrograms.Any(t => string.Equals(t, path, StringComparison.OrdinalIgnoreCase));

    /// <summary>Programı güvenilir olarak işaretler ya da işareti kaldırır (kaydetmek çağıranın işi).</summary>
    public void SetTrusted(string path, bool trusted)
    {
        TrustedPrograms.RemoveAll(t => string.Equals(t, path, StringComparison.OrdinalIgnoreCase));
        if (trusted) TrustedPrograms.Add(path);
    }

    /// <summary>Analiz kuralları için seçenek nesnesi üretir.</summary>
    public AnalysisOptions ToAnalysisOptions() => new()
    {
        NightRuleEnabled = NightRuleEnabled,
        NightStartHour = Math.Clamp(NightStartHour, 0, 23),
        NightEndHour = Math.Clamp(NightEndHour, 0, 23),
        LockedRuleEnabled = LockedRuleEnabled,
        TrustedPrograms = new HashSet<string>(TrustedPrograms, StringComparer.OrdinalIgnoreCase),
        Geo = Geo.Value,
        WatchCountries = WatchCountries.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(c => c.ToUpperInvariant()).Where(c => c.Length == 2).ToHashSet()
    };

    private static volatile Lazy<Network.GeoIpDatabase> Geo = new(Network.GeoIpDatabase.LoadDefault);

    /// <summary>Şu an kullanılan (önbellekteki) GeoIP veritabanı.</summary>
    public static Network.GeoIpDatabase CurrentGeo => Geo.Value;

    /// <summary>GeoIP veritabanını yeniden yükletir (kullanıcı güncelledikten sonra); sonraki analiz yeni veriyi kullanır.</summary>
    public static void ReloadGeo() => Geo = new(Network.GeoIpDatabase.LoadDefault);

    /// <summary>Varsayılan dosya yolu: %LOCALAPPDATA%\PrivacyWindows\settings.json.</summary>
    public static string DefaultPath() => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PrivacyWindows", "settings.json");

    /// <summary>Dosyadan okur; yoksa ya da bozuksa varsayılanlarla döner (hata fırlatmaz).</summary>
    public static UserSettings Load(string? path = null)
    {
        try
        {
            path ??= DefaultPath();
            return File.Exists(path) ? JsonSerializer.Deserialize<UserSettings>(File.ReadAllText(path), Json) ?? new() : new();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            return new();
        }
    }

    /// <summary>Dosyaya yazar (klasör yoksa oluşturur). Yazılamazsa false.</summary>
    public bool Save(string? path = null)
    {
        try
        {
            path ??= DefaultPath();
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, JsonSerializer.Serialize(this, Json));
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    /// <summary>
    /// Bu kayıt için balon bildirimi gösterilmeli mi? Ayarlara göre süzer.
    /// </summary>
    /// <param name="kind">Defter kaydının türü.</param>
    /// <param name="suspicious">Erişim kaydı için: gece ya da kilitliyken mi başladı.</param>
    public bool ShouldNotify(string kind, bool suspicious = false) => kind switch
    {
        "privacy.access.start" => NotifyAccess && (!NotifyAccessOnlyWhenSuspicious || suspicious),
        "privacy.access.removed" or "privacy.permission.change" => NotifyAccess,
        "alert.chain" => NotifyAlerts,
        "persistence.added" or "persistence.changed" => NotifyPersistence,
        "service.stop" or "service.uninstall" => NotifyService,
        _ when kind.StartsWith("archive.", StringComparison.Ordinal) => NotifyArchive,
        _ => true
    };
}
