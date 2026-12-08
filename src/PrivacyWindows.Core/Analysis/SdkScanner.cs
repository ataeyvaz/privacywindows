namespace PrivacyWindows.Core.Analysis;

/// <summary>Programın klasöründe bulunan bilinen bir izleme/analitik/hata raporu kütüphanesi.</summary>
/// <param name="File">Dosya adı.</param>
/// <param name="Product">Kütüphanenin ürünü/sahibi.</param>
/// <param name="Kind">Türü (analitik, çökme raporu, telemetri…).</param>
public sealed record SdkHit(string File, string Product, string Kind);

/// <summary>
/// Bir programın klasöründe bilinen izleme/analitik/çökme raporu kütüphanelerinin (SDK) bulunup bulunmadığına bakar.
/// Yalnızca DOSYA ADLARI eşleştirilir; dosya içeriği okunmaz. Yalnızca programın kendi klasörü ve bir alt düzey taranır,
/// en fazla <see cref="MaxEntries"/> dosyaya bakılır (hafif). Sonuç "bu program şu servislerle konuşabilir" ipucudur, kanıt değildir:
/// kütüphanenin bulunması kullanıldığı anlamına gelmez, bulunmaması da kullanılmadığı anlamına gelmez.
/// </summary>
public static class SdkScanner
{
    /// <summary>Taranan en fazla dosya sayısı.</summary>
    public const int MaxEntries = 2500;

    private static readonly (string Pattern, string Product, string Kind)[] Known =
    [
        ("Microsoft.ApplicationInsights", "Microsoft Application Insights", "analitik"),
        ("Microsoft.AppCenter", "Microsoft App Center", "analitik/çökme raporu"),
        ("Sentry", "Sentry", "çökme/hata raporu"),
        ("Bugsnag", "Bugsnag", "çökme/hata raporu"),
        ("Raygun", "Raygun", "çökme/hata raporu"),
        ("Rollbar", "Rollbar", "çökme/hata raporu"),
        ("BugSplat", "BugSplat", "çökme raporu"),
        ("CrashRpt", "CrashRpt", "çökme raporu"),
        ("crashpad_handler", "Crashpad (Chromium çökme raporlayıcı)", "çökme raporu"),
        ("breakpad", "Breakpad", "çökme raporu"),
        ("Crashlytics", "Firebase Crashlytics", "çökme raporu"),
        ("Firebase", "Google Firebase", "analitik/altyapı"),
        ("Google.Analytics", "Google Analytics", "analitik"),
        ("GoogleAnalytics", "Google Analytics", "analitik"),
        ("Mixpanel", "Mixpanel", "analitik"),
        ("Amplitude", "Amplitude", "analitik"),
        ("Segment.Analytics", "Segment", "analitik"),
        ("Datadog", "Datadog", "izleme/telemetri"),
        ("NewRelic", "New Relic", "izleme/telemetri"),
        ("AppsFlyer", "AppsFlyer", "reklam ölçümü"),
        ("Flurry", "Flurry (Yahoo)", "analitik"),
        ("OneSignal", "OneSignal", "bildirim/analitik"),
        ("Countly", "Countly", "analitik"),
        ("Snowplow", "Snowplow", "analitik"),
        ("Matomo", "Matomo", "analitik"),
        ("Telemetry", "Telemetri bileşeni", "telemetri")
    ];

    /// <summary>
    /// Verilen klasörde (ve bir alt düzeyde) bilinen kütüphaneleri arar. Klasör yoksa/okunamazsa boş liste.
    /// Windows klasörünün altındaki programlar taranmaz (sistem bileşenleri binlerce dosya içerir ve yanıltıcı sonuç verir).
    /// </summary>
    public static List<SdkHit> Scan(string? exePath)
    {
        var hits = new List<SdkHit>();
        try
        {
            var dir = exePath is null ? null : Path.GetDirectoryName(exePath);
            if (dir is null || !Directory.Exists(dir)) return hits;
            var win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            if (dir.StartsWith(win, StringComparison.OrdinalIgnoreCase)) return hits;

            var seen = 0;
            foreach (var f in Directory.EnumerateFiles(dir, "*", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 1, IgnoreInaccessible = true }))
            {
                if (++seen > MaxEntries) break;
                var name = Path.GetFileName(f);
                foreach (var (pattern, product, kind) in Known)
                    if (name.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                    {
                        if (!hits.Any(h => h.Product == product)) hits.Add(new SdkHit(name, product, kind));
                        break;
                    }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { }
        return hits;
    }
}
