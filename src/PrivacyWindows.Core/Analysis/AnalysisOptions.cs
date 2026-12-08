namespace PrivacyWindows.Core.Analysis;

/// <summary>
/// Analizin kullanıcı ayarlı kuralları (gece saatleri gibi). Panel ayarlarından gelir; servis defterine yazılmaz.
/// </summary>
public sealed class AnalysisOptions
{
    /// <summary>Gece kuralı açık mı (kamera/mikrofon/konum gece kullanılırsa bulgu üretir).</summary>
    public bool NightRuleEnabled { get; init; } = true;
    /// <summary>Gece başlangıç saati (yerel, 0–23).</summary>
    public int NightStartHour { get; init; } = 0;
    /// <summary>Gece bitiş saati (yerel, 0–23; bu saat gece sayılmaz). Başlangıçtan küçükse gece yarısını aşar (22→6).</summary>
    public int NightEndHour { get; init; } = 6;
    /// <summary>Saat dilimi (testlerde sabitlenebilsin diye).</summary>
    public TimeZoneInfo Zone { get; init; } = TimeZoneInfo.Local;
    /// <summary>IP → ülke veritabanı (yoksa null/boş: ülke özellikleri kapalı).</summary>
    public Network.GeoIpDatabase? Geo { get; init; }
    /// <summary>İzlenen ülke kodları (ör. "CN","RU"); bu ülkelerdeki sunuculara bağlantı bulgu üretir. Boşsa yalnızca ülke gösterilir.</summary>
    public IReadOnlySet<string> WatchCountries { get; init; } = new HashSet<string>();
    /// <summary>
    /// Kullanıcının "güvenilir" işaretlediği programların exe yolları (büyük/küçük harf duyarsız). Bunların bulguları Bilgi'ye indirilir
    /// (imza sahibi/içeriği değişmesi hariç) ve balon üretmez; KAYIT yine tam yapılır.
    /// </summary>
    public IReadOnlySet<string> TrustedPrograms { get; init; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    /// <summary>Kilitli oturumda kamera/mikrofon/konum kullanımı kuralı açık mı.</summary>
    public bool LockedRuleEnabled { get; init; } = true;

    /// <summary>Verilen an (UTC) gece saatlerine denk geliyor mu?</summary>
    public bool IsNight(DateTime utc)
    {
        if (!NightRuleEnabled || NightStartHour == NightEndHour) return false;
        var h = TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), Zone).Hour;
        return NightStartHour < NightEndHour
            ? h >= NightStartHour && h < NightEndHour
            : h >= NightStartHour || h < NightEndHour;
    }
}
