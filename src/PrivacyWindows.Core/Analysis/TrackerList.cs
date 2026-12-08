namespace PrivacyWindows.Core.Analysis;

/// <summary>Alan adının türü: kullanıcıya "bu bağlantı ne işe yarıyor" açıklaması için.</summary>
public enum TrackerCategory
{
    /// <summary>Reklam ağı / reklam açık artırması.</summary>
    Reklam,
    /// <summary>Kullanım analitiği, davranış izleme, oturum kaydı.</summary>
    Analitik,
    /// <summary>Üretici/yazılım telemetrisi (programın kendi kullanım verisi).</summary>
    Telemetri,
    /// <summary>Çökme ve hata raporu toplayıcı.</summary>
    HataRaporu,
    /// <summary>Sosyal ağların izleme/reklam piksel alan adları.</summary>
    SosyalIzleme,
    /// <summary>Yazılım/sistem güncelleme sunucusu (genellikle zararsız).</summary>
    Guncelleme
}

/// <summary>Sınıflandırılmış alan adı: kategori ve sahibi.</summary>
/// <param name="Category">Tür.</param>
/// <param name="Owner">Sahip şirket/ürün.</param>
public sealed record TrackerInfo(TrackerCategory Category, string Owner)
{
    /// <summary>Kategorinin Türkçe kısa adı.</summary>
    public string CategoryName => Category switch
    {
        TrackerCategory.Reklam => "Reklam",
        TrackerCategory.Analitik => "Analitik/izleme",
        TrackerCategory.Telemetri => "Telemetri",
        TrackerCategory.HataRaporu => "Çökme/hata raporu",
        TrackerCategory.SosyalIzleme => "Sosyal ağ izleme",
        _ => "Güncelleme"
    };

    /// <summary>Kullanıcıya düz Türkçe açıklama.</summary>
    public string Explanation => Category switch
    {
        TrackerCategory.Reklam => "reklam ağı; ne yaptığınıza göre reklam göstermek için kullanılır",
        TrackerCategory.Analitik => "kullanımınızı (tıklama, sayfa, süre) ölçen izleme servisi",
        TrackerCategory.Telemetri => "yazılımın kullanım/hata verisini üreticiye gönderdiği telemetri servisi",
        TrackerCategory.HataRaporu => "çökme ve hata raporu toplayan servis",
        TrackerCategory.SosyalIzleme => "sosyal ağın sizi sitelerde/uygulamalarda izleme (piksel/SDK) servisi",
        _ => "güncelleme sunucusu; genellikle zararsız"
    };

    /// <summary>Gizlilik açısından dikkat çeker mi? (güncelleme çekmez)</summary>
    public bool IsPrivacyRelevant => Category != TrackerCategory.Guncelleme;
}

/// <summary>
/// Elle derlenmiş, yerel alan adı listesi (internetten liste indirilmez — veri yerelliği kuralı).
/// Eşleşme sonek bazlıdır: "x.y.doubleclick.net" → "doubleclick.net". Liste kapsamlı değildir;
/// listede olmayan bir alan adı "güvenli" demek değildir, yalnızca "sınıflandırılamadı" demektir.
/// </summary>
public static class TrackerList
{
    private static readonly Dictionary<string, TrackerInfo> Map = Build();

    /// <summary>Listedeki alan adı sayısı.</summary>
    public static int Count => Map.Count;

    /// <summary>Alan adını sınıflandırır; listede yoksa null. Büyük/küçük harf ve sondaki nokta önemsizdir.</summary>
    public static TrackerInfo? Classify(string? domain)
    {
        if (string.IsNullOrWhiteSpace(domain)) return null;
        var d = domain.Trim().TrimEnd('.').ToLowerInvariant();
        while (true)
        {
            if (Map.TryGetValue(d, out var info)) return info;
            var dot = d.IndexOf('.');
            if (dot < 0) return null;
            d = d[(dot + 1)..]; // en soldaki etiketi at: a.b.c → b.c → c
        }
    }

    private static Dictionary<string, TrackerInfo> Build()
    {
        var m = new Dictionary<string, TrackerInfo>(StringComparer.Ordinal);
        void Add(TrackerCategory c, string owner, params string[] domains)
        {
            foreach (var d in domains) m[d] = new TrackerInfo(c, owner);
        }

        const TrackerCategory R = TrackerCategory.Reklam, A = TrackerCategory.Analitik, T = TrackerCategory.Telemetri,
            H = TrackerCategory.HataRaporu, S = TrackerCategory.SosyalIzleme, G = TrackerCategory.Guncelleme;

        Add(R, "Google", "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com", "2mdn.net", "googletagservices.com", "pagead2.googlesyndication.com");
        Add(R, "Amazon", "amazon-adsystem.com");
        Add(R, "Microsoft/Xandr", "adnxs.com", "ads.msn.com", "bat.bing.com");
        Add(R, "Criteo", "criteo.com", "criteo.net");
        Add(R, "Taboola", "taboola.com");
        Add(R, "Outbrain", "outbrain.com");
        Add(R, "Magnite", "rubiconproject.com");
        Add(R, "PubMatic", "pubmatic.com");
        Add(R, "OpenX", "openx.net");
        Add(R, "The Trade Desk", "adsrvr.org");
        Add(R, "Integral Ad Science", "adsafeprotected.com");
        Add(R, "Oracle Moat", "moatads.com");
        Add(R, "Index Exchange", "casalemedia.com");
        Add(R, "Smart AdServer", "smartadserver.com");
        Add(R, "Adform", "adform.net");
        Add(R, "Media.net", "media.net");
        Add(R, "LinkedIn", "ads.linkedin.com", "px.ads.linkedin.com");
        Add(R, "X (Twitter)", "ads-twitter.com", "ads-api.twitter.com");
        Add(R, "AOL/Yahoo", "advertising.com", "ads.yahoo.com");
        Add(R, "BidSwitch", "bidswitch.net");
        Add(R, "Sovrn", "lijit.com");
        Add(R, "33Across", "33across.com");
        Add(R, "Teads", "teads.tv");
        Add(R, "MediaMath", "mathtag.com");
        Add(R, "LiveRamp", "rlcdn.com");
        Add(R, "Oracle", "bluekai.com", "krxd.net");
        Add(R, "Adobe", "demdex.net", "everesttech.net");
        Add(R, "Yandex", "an.yandex.ru", "mc.yandex.ru", "mc.yandex.com");
        Add(R, "AppNexus", "appnexus.com");
        Add(R, "Quantcast", "quantserve.com", "quantcount.com");
        Add(R, "Yieldmo", "yieldmo.com");
        Add(R, "Unity Ads", "unityads.unity3d.com");
        Add(R, "AppLovin", "applovin.com", "applvn.com");
        Add(R, "ironSource", "supersonicads.com");

        Add(A, "Google", "google-analytics.com", "analytics.google.com", "googletagmanager.com", "stats.g.doubleclick.net");
        Add(A, "Comscore", "scorecardresearch.com");
        Add(A, "Hotjar", "hotjar.com", "hotjar.io");
        Add(A, "Mixpanel", "mixpanel.com");
        Add(A, "Segment", "segment.io", "segment.com");
        Add(A, "Amplitude", "amplitude.com");
        Add(A, "Heap", "heapanalytics.com");
        Add(A, "FullStory", "fullstory.com");
        Add(A, "Mouseflow", "mouseflow.com");
        Add(A, "Microsoft Clarity", "clarity.ms");
        Add(A, "Chartbeat", "chartbeat.com", "chartbeat.net");
        Add(A, "New Relic", "newrelic.com", "nr-data.net");
        Add(A, "Datadog", "datadoghq.com", "datadoghq.eu");
        Add(A, "Optimizely", "optimizely.com");
        Add(A, "Branch", "branch.io", "app.link");
        Add(A, "AppsFlyer", "appsflyer.com");
        Add(A, "Adjust", "adjust.com", "adjust.io");
        Add(A, "Kochava", "kochava.com");
        Add(A, "Singular", "singular.net");
        Add(A, "OneSignal", "onesignal.com");
        Add(A, "Braze", "braze.com", "appboy.com");
        Add(A, "Intercom", "intercom.io", "intercomcdn.com");
        Add(A, "Crazy Egg", "crazyegg.com");
        Add(A, "Matomo", "matomo.cloud");
        Add(A, "Plausible", "plausible.io");
        Add(A, "PostHog", "posthog.com");
        Add(A, "StatCounter", "statcounter.com");
        Add(A, "LaunchDarkly", "launchdarkly.com");
        Add(A, "Adobe Analytics", "omtrdc.net", "2o7.net");
        Add(A, "Cloudflare Insights", "cloudflareinsights.com");
        Add(A, "Hubspot", "hs-analytics.net", "hsadspixel.net");
        Add(A, "Pendo", "pendo.io");
        Add(A, "LogRocket", "logrocket.com", "lr-ingest.io");
        Add(A, "Google Firebase Analytics", "app-measurement.com");

        Add(T, "Microsoft", "vortex.data.microsoft.com", "data.microsoft.com", "events.data.microsoft.com", "telemetry.microsoft.com",
            "dc.services.visualstudio.com", "vortex-win.data.microsoft.com", "settings-win.data.microsoft.com",
            "self.events.data.microsoft.com", "browser.events.data.microsoft.com", "in.appcenter.ms", "pipe.aria.microsoft.com",
            "pipe.aria.microsoft.com");
        Add(T, "Mozilla", "telemetry.mozilla.org", "incoming.telemetry.mozilla.org");
        Add(T, "NVIDIA", "events.gfe.nvidia.com", "gfe.nvidia.com", "telemetry.nvidia.com");
        Add(T, "Cline", "otel.cline.bot");
        Add(T, "Google Firebase", "firebaselogging-pa.googleapis.com", "firebaseinstallations.googleapis.com", "firebaseremoteconfig.googleapis.com");
        Add(T, "Adobe", "geo2.adobe.com");
        Add(T, "JetBrains", "analytics.services.jetbrains.com", "resources.jetbrains.com");
        Add(T, "Unity", "cdp.cloud.unity3d.com", "perf-events.cloud.unity3d.com");
        Add(T, "Samsung", "samsungads.com", "samsungacr.com");
        // Gerçek defterden (2026-12) sınıflandırılamayan alanlar ve yaygın üretici/izleyici alanları
        Add(T, "Microsoft", "default.exp-tas.com", "ecs.office.com", "activity.windows.com", "cs.dds.microsoft.com", "continuum.dds.microsoft.com",
            "config.edge.skype.com", "exp.individual.githubcopilot.com", "win10-trt.msedge.net", "p-ring.msedge.net", "ev2-ring.msedge.net",
            "sqm.telemetry.microsoft.com", "sqm.microsoft.com", "oca.microsoft.com", "client-office365-tas.msedge.net", "wdcp.microsoft.com", "wdcpalt.microsoft.com");
        Add(R, "Microsoft", "arc.msn.com", "ris.api.iris.microsoft.com");
        Add(T, "GitKraken", "otel.gitkraken.com");
        Add(T, "Lenovo", "chifsr.lenovomm.com", "lenovomm.com");
        Add(A, "OpenAI", "ab.chatgpt.com");
        Add(A, "Datadog", "browser-intake-us5-datadoghq.com", "browser-intake-datadoghq.com", "browser-intake-datadoghq.eu");
        Add(A, "HUMAN (PerimeterX)", "px-cloud.net", "px-cdn.net", "perimeterx.net");
        Add(T, "Apple", "metrics.apple.com", "xp.apple.com", "supportmetrics.apple.com");
        Add(A, "Baidu", "hm.baidu.com");
        Add(A, "Alibaba", "mmstat.com");
        Add(S, "ByteDance", "log.snssdk.com", "mon.snssdk.com");
        Add(A, "Yandex", "metrika.yandex.ru", "metrica.yandex.com");
        Add(A, "Google", "stats.g.doubleclick.net", "analytics.googleapis.com");

        Add(H, "Microsoft", "watson.microsoft.com", "watson.telemetry.microsoft.com", "oca.telemetry.microsoft.com");
        Add(H, "Sentry", "sentry.io");
        Add(H, "Google Crashlytics", "crashlytics.com", "report.crashlytics.com");
        Add(H, "Bugsnag", "bugsnag.com");
        Add(H, "Rollbar", "rollbar.com");
        Add(H, "Mozilla", "crash-reports.mozilla.com", "crash-stats.mozilla.com");

        Add(S, "Meta", "connect.facebook.net", "graph.facebook.com", "pixel.facebook.com", "an.facebook.com");
        Add(S, "TikTok", "analytics.tiktok.com", "ads.tiktok.com", "business-api.tiktok.com", "log.byteoversea.com");
        Add(S, "X (Twitter)", "analytics.twitter.com", "static.ads-twitter.com");
        Add(S, "Snap", "tr.snapchat.com", "sc-static.net");
        Add(S, "Pinterest", "ct.pinterest.com", "analytics.pinterest.com");
        Add(S, "LinkedIn", "snap.licdn.com");

        Add(G, "Microsoft", "windowsupdate.com", "update.microsoft.com", "delivery.mp.microsoft.com", "download.windowsupdate.com", "tlu.dl.delivery.mp.microsoft.com");
        Add(G, "Google", "update.googleapis.com", "edgedl.me.gvt1.com", "dl.google.com");
        Add(G, "Mozilla", "aus5.mozilla.org", "download.mozilla.org");

        return m;
    }
}
