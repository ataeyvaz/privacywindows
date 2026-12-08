namespace PrivacyWindows.Core.Evidence;

/// <summary>
/// Saklama (arşivleme) ayarları ve arayüz → servis istek dosyası sözleşmesi.
/// Arayüz salt-okur olduğu için arşivlemeyi kendisi yapmaz; veri klasöründeki "requests" alt klasörüne bir istek
/// dosyası bırakır, defterin tek yazarı olan servis işi yapar ve sonucu deftere kaydeder.
/// </summary>
public static class RetentionPolicy
{
    /// <summary>Varsayılan: bu kadar gün tam ayrıntıyla defterde kalır.</summary>
    public const int DefaultKeepDays = 30;
    /// <summary>Defter bu boyutu aşarsa daha sıkı davranılır (<see cref="PressureKeepDays"/>).</summary>
    public const long SizeTriggerBytes = 500L * 1024 * 1024;
    /// <summary>Boyut sınırı aşılınca tam ayrıntı süresi.</summary>
    public const int PressureKeepDays = 7;
    /// <summary>Elle istekte izin verilen en kısa süre (bugünkü kayıtlar hep kalır).</summary>
    public const int MinKeepDays = 1;
    /// <summary>Elle istekte izin verilen en uzun süre.</summary>
    public const int MaxKeepDays = 3650;
    /// <summary>Otomatik arşivleme, en eski kayıt bu kadar gün fazla eskiyse başlar (ayda bir olsun diye).</summary>
    public const int AutoSlackDays = 7;

    /// <summary>İstek klasörünün adı (veri klasörü altında).</summary>
    public const string RequestsDirName = "requests";
    /// <summary>İstek dosyası adı öneki.</summary>
    public const string RequestPrefix = "archive-request-";
    /// <summary>Arşiv klasörünün adı (veri klasörü altında).</summary>
    public const string ArchiveDirName = "archive";

    /// <summary>Veri klasöründen arşiv klasörü yolu.</summary>
    public static string ArchiveDir(string dataDir) => Path.Combine(dataDir, ArchiveDirName);

    /// <summary>Veri klasöründen istek klasörü yolu.</summary>
    public static string RequestsDir(string dataDir) => Path.Combine(dataDir, RequestsDirName);

    /// <summary>Servise "şu kadar günden eski kayıtları arşivle" isteği bırakır. Dosya adı benzersizdir.</summary>
    /// <returns>Yazılan istek dosyasının yolu.</returns>
    /// <exception cref="UnauthorizedAccessException">İstek klasörüne yazma izni yoksa.</exception>
    public static string RequestArchive(string dataDir, int keepDays)
    {
        keepDays = Math.Clamp(keepDays, MinKeepDays, MaxKeepDays);
        var path = Path.Combine(RequestsDir(dataDir), $"{RequestPrefix}{Guid.NewGuid():N}.txt");
        File.WriteAllText(path, $"days={keepDays}\r\nby={Environment.UserName}\r\n");
        return path;
    }

    /// <summary>İstek dosyasından gün sayısını okur; bozuksa varsayılanı döndürür.</summary>
    public static (int KeepDays, string By) ParseRequest(string text)
    {
        var days = DefaultKeepDays;
        var by = "?";
        foreach (var line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (line.StartsWith("days=", StringComparison.Ordinal) && int.TryParse(line[5..], out var d)) days = Math.Clamp(d, MinKeepDays, MaxKeepDays);
            else if (line.StartsWith("by=", StringComparison.Ordinal)) by = line[3..];
        }
        return (days, by);
    }

    /// <summary>
    /// Otomatik arşivleme gerekli mi? Gerekliyse kaç günlük kayıt tam ayrıntıyla kalmalı.
    /// </summary>
    /// <param name="oldestUtc">Defterdeki en eski kaydın zamanı.</param>
    /// <param name="nowUtc">Şimdi.</param>
    /// <param name="dbBytes">Defter dosyası boyutu.</param>
    /// <returns>Arşivlenecekse tam ayrıntı gün sayısı; gerekmiyorsa null.</returns>
    public static int? AutoKeepDays(DateTime? oldestUtc, DateTime nowUtc, long dbBytes)
    {
        if (oldestUtc is null) return null;
        var age = nowUtc - oldestUtc.Value;
        if (dbBytes > SizeTriggerBytes && age > TimeSpan.FromDays(PressureKeepDays)) return PressureKeepDays;
        if (age > TimeSpan.FromDays(DefaultKeepDays + AutoSlackDays)) return DefaultKeepDays;
        return null;
    }
}
