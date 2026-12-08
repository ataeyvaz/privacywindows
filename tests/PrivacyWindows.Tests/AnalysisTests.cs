using System.Text.Json;
using PrivacyWindows.Core.Analysis;
using PrivacyWindows.Core.Evidence;
using PrivacyWindows.Core.Network;
using PrivacyWindows.Core.Signatures;

namespace PrivacyWindows.Tests;

public sealed class AnalysisTests
{
    private static readonly DateTime T0 = new(2026, 12, 8, 12, 0, 0, DateTimeKind.Utc);
    private static long _id;

    private static EvidenceEvent Ev(string kind, string source, object payload, double secondsAfter = 0) =>
        new(++_id, T0.AddSeconds(secondsAfter).Ticks, kind, source, JsonSerializer.Serialize(payload), "", "");

    private static EvidenceEvent Proc(int pid, string image, int ppid, string parent, double sec) =>
        Ev("process.start", image, new { pid, parentPid = ppid, parent, startUtc = T0.AddSeconds(sec) }, sec);

    private static ImageSignature Sig(string status, string? signer = null) =>
        new(status, signer, null, false, null, 1, T0, null);

    [Theory]
    [InlineData("a.b.doubleclick.net", TrackerCategory.Reklam)]
    [InlineData("DoubleClick.net.", TrackerCategory.Reklam)]
    [InlineData("www.google-analytics.com", TrackerCategory.Analitik)]
    [InlineData("o123.ingest.sentry.io", TrackerCategory.HataRaporu)]
    [InlineData("download.windowsupdate.com", TrackerCategory.Guncelleme)]
    public void Alan_adi_sonek_eslesmesiyle_siniflanir(string domain, TrackerCategory expected) =>
        Assert.Equal(expected, TrackerList.Classify(domain)?.Category);

    [Theory]
    [InlineData("ornek.com")]
    [InlineData("com")]
    [InlineData("")]
    [InlineData(null)]
    public void Listede_olmayan_alan_adi_null(string? domain) => Assert.Null(TrackerList.Classify(domain));

    [Theory]
    [InlineData("127.0.0.1", true)]
    [InlineData("192.168.1.20", true)]
    [InlineData("10.1.2.3", true)]
    [InlineData("172.20.0.1", true)]
    [InlineData("172.40.0.1", false)]
    [InlineData("8.8.8.8", false)]
    [InlineData("::1", true)]
    [InlineData("fe80::1", true)]
    [InlineData("2a00:1450::1", false)]
    public void Yerel_adres_ayrimi(string ip, bool local) => Assert.Equal(local, ActivityAnalyzer.IsLocalAddress(ip));

    [Fact]
    public void Ag_trafigi_programa_toplanir_yerel_ayrilir_izleyici_siniflanir()
    {
        var evs = new[]
        {
            Ev("net.flow", @"C:\a\chrome.exe", new { remote = "1.1.1.1", port = 443, domain = "www.google-analytics.com", bytesOut = 3000, bytesIn = 500 }),
            Ev("net.flow", @"C:\a\chrome.exe", new { remote = "1.1.1.2", port = 443, domain = "ornek.com", bytesOut = 1000, bytesIn = 9000 }),
            Ev("net.flow", @"C:\a\chrome.exe", new { remote = "127.0.0.1", port = 5000, domain = (string?)null, bytesOut = 99999, bytesIn = 99999 }),
            Ev("dns.query", @"C:\a\chrome.exe", new { name = "ads.doubleclick.net", type = "A", count = 3 }),
        };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), T0.AddHours(-1), T0.AddHours(1));
        var p = r.Programs[@"C:\a\chrome.exe"];
        Assert.Equal(4000, p.BytesOut);
        Assert.Equal(9500, p.BytesIn);
        Assert.Equal(199998, p.LocalBytes);
        Assert.Single(p.TrackerDomains);
        Assert.Contains("ads.doubleclick.net", p.TrackerDnsOnly);
        Assert.Contains(r.Findings, f => f.Title.Contains("izleme/telemetri"));
    }

    [Fact]
    public void Kamera_oturumu_eslesir_imzasiz_program_uyari_olur()
    {
        var app = "C:#Tools#spy.exe";
        var evs = new[]
        {
            Ev("privacy.access.start", "x", new { capability = "webcam", app, hive = "HKU", startUtc = T0 }, 0),
            Ev("privacy.access.stop", "x", new { capability = "webcam", app, hive = "HKU", startUtc = T0, stopUtc = T0.AddSeconds(90), durationSec = 90.0 }, 90),
        };
        var sigs = new Dictionary<string, ImageSignature>(StringComparer.OrdinalIgnoreCase) { [@"C:\Tools\spy.exe"] = Sig(SignatureStatus.Unsigned) };
        var r = ActivityAnalyzer.Analyze(evs, sigs, T0.AddHours(-1), T0.AddHours(1));
        var s = Assert.Single(r.Access);
        Assert.Equal(TimeSpan.FromSeconds(90), s.Duration(T0.AddHours(1)));
        Assert.Contains(r.Findings, f => f.Severity == Severity.Uyari && f.Title.Contains("kamerayı"));
    }

    [Fact]
    public void Imzali_program_kamera_kullanimi_yalniz_bilgi()
    {
        var evs = new[] { Ev("privacy.access.start", "x", new { capability = "microphone", app = @"C:\z\ok.exe", hive = "HKU", startUtc = T0 }) };
        var sigs = new Dictionary<string, ImageSignature>(StringComparer.OrdinalIgnoreCase) { [@"C:\z\ok.exe"] = Sig(SignatureStatus.Valid, "Acme") };
        var r = ActivityAnalyzer.Analyze(evs, sigs, T0.AddHours(-1), T0.AddHours(1));
        Assert.Null(r.Access[0].EndUtc); // sürüyor
        Assert.All(r.Findings.Where(f => f.Title.Contains("mikrofonu")), f => Assert.Equal(Severity.Bilgi, f.Severity));
    }

    [Fact]
    public void Kalp_atisi_bosluklari_kesinti_olarak_bulunur()
    {
        var evs = new List<EvidenceEvent>();
        for (var m = 0; m <= 5; m++) evs.Add(Ev("service.heartbeat", "s", new { }, m * 60));
        for (var m = 40; m <= 42; m++) evs.Add(Ev("service.heartbeat", "s", new { }, m * 60)); // 35 dk boşluk
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), T0, T0.AddMinutes(43));
        var gap = Assert.Single(r.Health.Gaps);
        Assert.Equal(TimeSpan.FromMinutes(35), gap.ToUtc - gap.FromUtc);
        Assert.False(r.Health.SilentNow);
        Assert.Contains(r.Findings, f => f.Title.StartsWith("İzleme kesintisi"));
    }

    [Fact]
    public void Son_kayit_cok_eskiyse_su_an_sessiz()
    {
        var evs = new[] { Ev("service.heartbeat", "s", new { }, 0) };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), T0, T0.AddMinutes(30));
        Assert.True(r.Health.SilentNow);
    }

    [Fact]
    public void Cok_yukleme_ve_degistirilmis_imza_bulgu_uretir()
    {
        var evs = new[]
        {
            Ev("net.flow", @"C:\a\sync.exe", new { remote = "9.9.9.9", port = 443, domain = "bulut.ornek", bytesOut = 20_000_000L, bytesIn = 1000 }),
            Ev("net.flow", @"C:\a\evil.exe", new { remote = "9.9.9.8", port = 80, domain = (string?)null, bytesOut = 10, bytesIn = 10 }),
        };
        var sigs = new Dictionary<string, ImageSignature>(StringComparer.OrdinalIgnoreCase) { [@"C:\a\evil.exe"] = Sig(SignatureStatus.Tampered) };
        var r = ActivityAnalyzer.Analyze(evs, sigs, T0.AddHours(-1), T0.AddHours(1));
        Assert.Contains(r.Findings, f => f.Title.Contains("çok veri gönderdi"));
        Assert.Contains(r.Findings, f => f.Severity == Severity.Uyari && f.Title.Contains("DEĞİŞTİRİLMİŞ"));
        Assert.Equal(Severity.Uyari, r.Findings[0].Severity); // önem sırası
    }

    [Fact]
    public void ClickFix_zinciri_iki_indiricide_guclu_uyari()
    {
        var evs = new[]
        {
            Proc(100, @"C:\Windows\explorer.exe", 1, "", 0),
            Proc(200, @"C:\Windows\System32\cmd.exe", 100, @"C:\Windows\explorer.exe", 5),
            Proc(300, @"C:\Windows\System32\curl.exe", 200, @"C:\Windows\System32\cmd.exe", 6),
            Proc(400, @"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", 200, @"C:\Windows\System32\cmd.exe", 8),
        };
        var found = ChainDetector.Detect(evs);
        var f = Assert.Single(found, x => x.Rule == "clickfix" && x.Severity == "uyari");
        Assert.Equal(["explorer.exe", "cmd.exe", "curl.exe", "powershell.exe"], f.Chain);
    }

    [Fact]
    public void Tek_indirici_yalniz_dikkat_ve_normal_kullanim_sessiz()
    {
        var one = new[]
        {
            Proc(200, @"C:\Windows\System32\cmd.exe", 100, @"C:\Windows\explorer.exe", 5),
            Proc(300, @"C:\Windows\System32\curl.exe", 200, @"C:\Windows\System32\cmd.exe", 6),
        };
        Assert.Equal("dikkat", Assert.Single(ChainDetector.Detect(one)).Severity);

        var normal = new[]
        {
            Proc(200, @"C:\Windows\System32\cmd.exe", 100, @"C:\Windows\explorer.exe", 5),
            Proc(300, @"C:\Windows\System32\where.exe", 200, @"C:\Windows\System32\cmd.exe", 6),
            Proc(301, @"C:\Windows\System32\whoami.exe", 200, @"C:\Windows\System32\cmd.exe", 7),
        };
        Assert.Empty(ChainDetector.Detect(normal));

        var late = new[] // 5 dk sonra: pencere dışı
        {
            Proc(200, @"C:\Windows\System32\cmd.exe", 100, @"C:\Windows\explorer.exe", 0),
            Proc(300, @"C:\Windows\System32\curl.exe", 200, @"C:\Windows\System32\cmd.exe", 300),
        };
        Assert.Empty(ChainDetector.Detect(late));
    }

    [Fact]
    public void Ofis_programi_kabuk_baslatirsa_uyari()
    {
        var evs = new[] { Proc(500, @"C:\Windows\System32\cmd.exe", 450, @"C:\Program Files\Office\WINWORD.EXE", 3) };
        Assert.Equal("office-spawn", Assert.Single(ChainDetector.Detect(evs)).Rule);
    }

    [Fact]
    public void Rapor_html_uretir_ve_icerigi_kacirir()
    {
        var evs = new[] { Ev("net.flow", @"C:\a\<b>.exe", new { remote = "9.9.9.9", port = 443, domain = "x.doubleclick.net", bytesOut = 2048, bytesIn = 1 }) };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), T0.AddHours(-1), T0.AddHours(1));
        var html = ReportBuilder.Html(r, "Son 24 saat", chainVerified: true);
        Assert.Contains("gizlilik raporu", html);
        Assert.Contains("&lt;b&gt;.exe", html);
        Assert.DoesNotContain("<b>.exe", html);
        Assert.Contains("doubleclick.net", html);
        Assert.Contains("sağlam", html);
    }

    [Fact]
    public void Aciklayici_bozuk_icerikte_cokmez_ve_izleyiciyi_belirtir()
    {
        var flow = Ev("net.flow", @"C:\a\x.exe", new { remote = "9.9.9.9", port = 443, domain = "a.doubleclick.net", bytesOut = 1, bytesIn = 1 });
        Assert.Contains("reklam", EventExplainer.Explain(flow));
        Assert.Equal("", EventExplainer.Explain(flow with { Payload = "bozuk{" }));
    }
}

public sealed class AnalysisGapTests
{
    private static readonly DateTime T0 = new(2026, 12, 8, 12, 0, 0, DateTimeKind.Utc);
    private static long _id = 1000;
    private static EvidenceEvent Ev(string kind, double sec) => new(++_id, T0.AddSeconds(sec).Ticks, kind, "s", "{}", "", "");

    [Fact]
    public void Duzgun_kapanis_kayitli_bosluk_bilgi_kayitsiz_bosluk_dikkat()
    {
        var evs = new[]
        {
            Ev("service.heartbeat", 0), Ev("service.stop", 30),          // düzgün kapanış
            Ev("service.start", 3600), Ev("service.heartbeat", 3660),
            Ev("service.heartbeat", 7200),                               // 1 sa kayıtsız boşluk
        };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), T0, T0.AddSeconds(7230));
        Assert.Equal(2, r.Health.Gaps.Count);
        Assert.Contains(r.Findings, f => f.Severity == Severity.Bilgi && f.Title.StartsWith("İzleme duruş süresi"));
        Assert.Contains(r.Findings, f => f.Severity == Severity.Dikkat && f.Title.Contains("kapanış kaydı YOK"));
    }

    [Fact]
    public void Magaza_paketi_imzasiz_sayilip_uyarilmaz()
    {
        var img = @"C:\Program Files\WindowsApps\WhatsApp\WhatsApp.exe";
        var evs = new[] { new EvidenceEvent(1, T0.Ticks, "net.flow", img, """{"remote":"9.9.9.9","port":443,"domain":"web.whatsapp.com","bytesOut":10,"bytesIn":10}""", "", "") };
        var sigs = new Dictionary<string, ImageSignature>(StringComparer.OrdinalIgnoreCase) { [img] = new("unsigned", null, null, false, null, 1, T0, null) };
        var r = ActivityAnalyzer.Analyze(evs, sigs, T0.AddHours(-1), T0.AddHours(1));
        Assert.DoesNotContain(r.Findings, f => f.Title.Contains("imzasız"));
    }
}

public sealed class UrlTests
{
    private static readonly DateTime T0 = new(2026, 12, 8, 12, 0, 0, DateTimeKind.Utc);
    private static long _id = 5000;
    private static EvidenceEvent Url(string image, object payload) => new(++_id, T0.Ticks, "net.url", image, System.Text.Json.JsonSerializer.Serialize(payload), "", "");

    [Theory]
    [InlineData("http://example.com/a/b?token=SECRET&x=1", "http", "example.com", "/a/b", "token,x")]
    [InlineData("https://user:pass@Example.COM:8443/p?k=v#frag", "https", "example.com", "/p", "k")]
    [InlineData("example.com/yol?a=1", "?", "example.com", "/yol", "a")]
    [InlineData("http://example.com", "http", "example.com", "/", "")]
    [InlineData("https://x.com/u/0123456789abcdef0123456789abcdef/d", "https", "x.com", "/u/{…}/d", "")]
    [InlineData("https://x.com/dl/AbCdEfGhIjKlMnOpQrSt1234/f", "https", "x.com", "/dl/{…}/f", "")]
    public void Adres_temizlenir_sorgu_degerleri_ve_parola_atilir(string raw, string scheme, string host, string path, string keys)
    {
        var u = UrlSanitizer.Sanitize(raw)!;
        Assert.Equal((scheme, host, path), (u.Scheme, u.Host, u.Path));
        Assert.Equal(keys, string.Join(",", u.QueryKeys));
        Assert.DoesNotContain("SECRET", u.Path + string.Join("", u.QueryKeys));
        Assert.DoesNotContain("pass", u.Host + u.Path);
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    [InlineData("http://localhost:5000/x")]
    [InlineData("http://192.168.1.5/x")]
    [InlineData("http://127.0.0.1/x")]
    public void Bos_ve_yerel_adresler_kaydedilmez(string? raw) => Assert.Null(UrlSanitizer.Sanitize(raw));

    [Fact]
    public void Toplayici_ayni_adresi_birlestirir_ve_siniri_asmaz()
    {
        var agg = new UrlAggregator();
        var u = UrlSanitizer.Sanitize("http://a.com/p?x=1")!;
        agg.Add("p.exe", 1, "wininet", u, T0);
        agg.Add("p.exe", 2, "wininet", u, T0.AddSeconds(5));
        var rec = agg.Drain(out var dropped);
        Assert.Single(rec);
        Assert.Contains("\"count\":2", rec[0].Payload);
        Assert.Equal(0, dropped);
        Assert.Empty(agg.Drain(out _));
    }

    [Fact]
    public void Komut_yorumlayici_dogrudan_IPye_giderse_uyari_alan_adina_giderse_dikkat()
    {
        var evs = new[]
        {
            Url(@"C:\Windows\System32\mshta.exe", new { scheme = "http", host = "62.133.61.29", path = "/yrjrs/tsrj.bba", queryKeys = Array.Empty<string>(), count = 1, via = "wininet" }),
            Url(@"C:\Windows\System32\certutil.exe", new { scheme = "http", host = "ornek.com", path = "/x.exe", queryKeys = Array.Empty<string>(), count = 1, via = "wininet" }),
            Url(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", new { scheme = "?", host = "crls.ssl.com", path = "/a.crl", queryKeys = Array.Empty<string>(), count = 3, via = "winhttp" }),
        };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, PrivacyWindows.Core.Signatures.ImageSignature>(), T0.AddHours(-1), T0.AddHours(1));
        Assert.Contains(r.Findings, f => f.Severity == Severity.Uyari && f.Title.Contains("mshta.exe") && f.Title.Contains("IP"));
        Assert.Contains(r.Findings, f => f.Severity == Severity.Dikkat && f.Title.Contains("certutil.exe"));
        Assert.DoesNotContain(r.Findings, f => f.Title.Contains("powershell.exe")); // CRL gürültüsü bulgu üretmez
        Assert.Contains("62.133.61.29", ReportBuilder.Html(r, "t"));
    }
}
