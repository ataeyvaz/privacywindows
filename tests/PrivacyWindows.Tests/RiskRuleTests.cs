using System.Text.Json;
using PrivacyWindows.Core.Analysis;
using PrivacyWindows.Core.Evidence;
using PrivacyWindows.Core.Signatures;

namespace PrivacyWindows.Tests;

/// <summary>Risk skoru, gece ve kilitli oturum kuralları.</summary>
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public sealed class RiskRuleTests
{
    private static readonly DateTime T0 = new(2026, 12, 8, 12, 0, 0, DateTimeKind.Utc);
    private static long _id = 10_000;

    private static EvidenceEvent Ev(string kind, string source, object payload, double secondsAfter = 0) =>
        new(++_id, T0.AddSeconds(secondsAfter).Ticks, kind, source, JsonSerializer.Serialize(payload), "", "");

    private static readonly AnalysisOptions Utc = new() { Zone = TimeZoneInfo.Utc };

    private static EvidenceEvent Access(string kind, string cap, DateTime when, DateTime start, DateTime? stop = null) =>
        new(++_id, when.Ticks, kind, @"C:\a\x.exe", JsonSerializer.Serialize(new { hive = "HKU", capability = cap, app = @"C:\a\x.exe", startUtc = start, stopUtc = stop }), "", "");

    [Fact]
    public void Gece_kamera_kullanimi_bulgu_uretir_ve_skora_yansir()
    {
        var night = new DateTime(2026, 12, 8, 3, 0, 0, DateTimeKind.Utc);
        var evs = new[]
        {
            Access("privacy.access.start", "webcam", night, night),
            Access("privacy.access.stop", "webcam", night.AddMinutes(1), night, night.AddMinutes(1)),
        };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), night.AddHours(-1), night.AddHours(2), Utc);
        Assert.Contains(r.Findings, f => f.Title.Contains("gece saatlerinde") && f.Severity == Severity.Dikkat);
        Assert.True(r.Programs[@"C:\a\x.exe"].Risk.Score >= 10);
    }

    [Fact]
    public void Gunduz_kullanimi_gece_bulgusu_uretmez()
    {
        var day = new DateTime(2026, 12, 8, 14, 0, 0, DateTimeKind.Utc);
        var evs = new[] { Access("privacy.access.start", "webcam", day, day) };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), day.AddHours(-1), day.AddHours(1), Utc);
        Assert.DoesNotContain(r.Findings, f => f.Title.Contains("gece saatlerinde"));
    }

    [Fact]
    public void Kilitliyken_mikrofon_kullanimi_UYARI_olur()
    {
        var t = new DateTime(2026, 12, 8, 14, 0, 0, DateTimeKind.Utc);
        var evs = new[]
        {
            new EvidenceEvent(++_id, t.Ticks, "session.lock", "PrivacyWindows.Service", "{}", "", ""),
            Access("privacy.access.start", "microphone", t.AddMinutes(5), t.AddMinutes(5)),
            new EvidenceEvent(++_id, t.AddMinutes(9).Ticks, "session.unlock", "PrivacyWindows.Service", "{}", "", ""),
        };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), t.AddHours(-1), t.AddHours(1), Utc);
        Assert.Contains(r.Findings, f => f.Title.Contains("KİLİTLİYKEN") && f.Severity == Severity.Uyari);
        Assert.True(r.Programs[@"C:\a\x.exe"].Risk.Score >= 25);
    }

    [Fact]
    public void Gece_araligi_gece_yarisini_asabilir()
    {
        var o = new AnalysisOptions { Zone = TimeZoneInfo.Utc, NightStartHour = 22, NightEndHour = 6 };
        Assert.True(o.IsNight(new DateTime(2026, 1, 1, 23, 0, 0, DateTimeKind.Utc)));
        Assert.True(o.IsNight(new DateTime(2026, 1, 1, 5, 59, 0, DateTimeKind.Utc)));
        Assert.False(o.IsNight(new DateTime(2026, 1, 1, 12, 0, 0, DateTimeKind.Utc)));
    }

    [Fact]
    public void Risk_skoru_bulgu_olmayan_programda_sifirdir()
    {
        var evs = new[] { Ev("net.flow", @"C:\a\calm.exe", new { remote = "1.1.1.1", port = 443, domain = "ornek.com", bytesOut = 100, bytesIn = 100 }) };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), T0, T0.AddHours(1));
        Assert.Equal(0, r.Programs[@"C:\a\calm.exe"].Risk.Score);
    }

    private static EvidenceEvent SigEv(string path, string status, string? signer, string sha, double min) =>
        new(++_id, T0.AddMinutes(min).Ticks, "image.signature", path,
            new ImageSignature(status, signer, "CA", false, sha, 1000, T0, null).ToPayload(), "", "");

    [Fact]
    public void Imza_sahibi_degisirse_UYARI()
    {
        var h = new[] { SigEv(@"C:\a\app.exe", SignatureStatus.Valid, "Acme Ltd", "aa", -600), SigEv(@"C:\a\app.exe", SignatureStatus.Valid, "Evil Corp", "bb", 5) };
        var f = ActivityAnalyzer.SignatureChanges(h, T0, T0.AddHours(1));
        Assert.Contains(f, x => x.Severity == Severity.Uyari && x.Title.Contains("imza sahibi DEĞİŞTİ"));
    }

    [Fact]
    public void Ayni_imzaciyla_guncelleme_yalnizca_bilgidir()
    {
        var h = new[] { SigEv(@"C:\a\app.exe", SignatureStatus.Valid, "Acme Ltd", "aa", -600), SigEv(@"C:\a\app.exe", SignatureStatus.Valid, "Acme Ltd", "bb", 5) };
        var f = ActivityAnalyzer.SignatureChanges(h, T0, T0.AddHours(1));
        Assert.All(f, x => Assert.Equal(Severity.Bilgi, x.Severity));
        Assert.Single(f);
    }

    [Fact]
    public void Gecerli_imza_gecersiz_olursa_UYARI_ve_donem_disi_degisim_yok_sayilir()
    {
        var bad = new[] { SigEv(@"C:\a\app.exe", SignatureStatus.Valid, "Acme Ltd", "aa", -600), SigEv(@"C:\a\app.exe", SignatureStatus.Tampered, "Acme Ltd", "bb", 5) };
        Assert.Contains(ActivityAnalyzer.SignatureChanges(bad, T0, T0.AddHours(1)), x => x.Severity == Severity.Uyari);
        Assert.Empty(ActivityAnalyzer.SignatureChanges(bad, T0.AddHours(2), T0.AddHours(3))); // değişim dönem dışında
    }

    [Fact]
    public void Ayni_sirkete_konusan_birden_cok_program_capraz_bulgu_uretir()
    {
        var evs = new List<EvidenceEvent>();
        foreach (var n in new[] { "a", "b", "c", "d", "e" })
            evs.Add(Ev("net.flow", $@"C:\x\{n}.exe", new { remote = "1.1.1.1", port = 443, domain = "www.google-analytics.com", bytesOut = 10, bytesIn = 10 }));
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), T0, T0.AddHours(1));
        Assert.Contains(r.Findings, f => f.Title.Contains("5 farklı program") && f.Severity == Severity.Dikkat && f.Program is null);
    }

    [Fact]
    public void Iki_program_capraz_bulgu_uretmez()
    {
        var evs = new[]
        {
            Ev("net.flow", @"C:\x\a.exe", new { remote = "1.1.1.1", port = 443, domain = "www.google-analytics.com", bytesOut = 10, bytesIn = 10 }),
            Ev("net.flow", @"C:\x\b.exe", new { remote = "1.1.1.1", port = 443, domain = "www.google-analytics.com", bytesOut = 10, bytesIn = 10 }),
        };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), T0, T0.AddHours(1));
        Assert.DoesNotContain(r.Findings, f => f.Title.Contains("farklı program"));
    }

    [Fact]
    public void Davranis_profili_olagandisi_saatte_erisimi_yakalar()
    {
        var t = new DateTime(2026, 12, 8, 3, 0, 0, DateTimeKind.Utc); // 03 UTC
        var evs = new[] { Access("privacy.access.start", "microphone", t, t) };
        var bins = new int[24];
        bins[10] = 25; bins[11] = 25; bins[14] = 10; // 10–14 UTC arası çalışıyor
        var baseline = new Dictionary<string, int[]> { [@"C:\a\x.exe"] = bins };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), t.AddHours(-1), t.AddHours(1), Utc, null, baseline);
        Assert.Contains(r.Findings, f => f.Title.Contains("normalde çalışmadığı saatte"));
    }

    [Fact]
    public void Davranis_profili_yetersiz_gecmiste_yargi_vermez()
    {
        var t = new DateTime(2026, 12, 8, 3, 0, 0, DateTimeKind.Utc);
        var evs = new[] { Access("privacy.access.start", "microphone", t, t) };
        var bins = new int[24];
        bins[12] = 5;
        var baseline = new Dictionary<string, int[]> { [@"C:\a\x.exe"] = bins };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), t.AddHours(-1), t.AddHours(1), Utc, null, baseline);
        Assert.DoesNotContain(r.Findings, f => f.Title.Contains("normalde çalışmadığı"));
    }

    [Fact]
    public void GeoIp_arama_ve_izlenen_ulke_bulgusu()
    {
        var geo = PrivacyWindows.Core.Network.GeoIpDatabase.Load(["\"1.2.3.0\",\"1.2.3.255\",\"CN\"", "8.8.8.0,8.8.8.255,US", "bozuk satir", "::1,::2,XX"]);
        Assert.True(geo.IsLoaded);
        Assert.Equal("CN", geo.Lookup("1.2.3.77"));
        Assert.Equal("US", geo.Lookup("8.8.8.8"));
        Assert.Null(geo.Lookup("9.9.9.9"));
        var opts = new AnalysisOptions { Zone = TimeZoneInfo.Utc, Geo = geo, WatchCountries = new HashSet<string> { "CN" } };
        var evs = new[] { Ev("net.flow", @"C:\a\x.exe", new { remote = "1.2.3.77", port = 443, domain = "ornek.cn", bytesOut = 500, bytesIn = 500 }) };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), T0, T0.AddHours(1), opts);
        Assert.Contains(r.Findings, f => f.Title.Contains("izlediğiniz ülkelerdeki") && f.Title.Contains("Çin"));
        Assert.Equal("CN", r.Programs[@"C:\a\x.exe"].Domains["ornek.cn"].Country);
    }

    [Fact]
    public void Kilitliyken_gonderilen_veri_ayri_toplanir()
    {
        var evs = new[]
        {
            Ev("net.flow", @"C:\a\x.exe", new { remote = "1.1.1.1", port = 443, domain = "ornek.com", bytesOut = 1_000_000, bytesIn = 0 }, 0),
            Ev("session.lock", "PrivacyWindows.Service", new { }, 10),
            Ev("net.flow", @"C:\a\x.exe", new { remote = "1.1.1.1", port = 443, domain = "ornek.com", bytesOut = 3_000_000, bytesIn = 0 }, 20),
            Ev("session.unlock", "PrivacyWindows.Service", new { }, 30),
            Ev("net.flow", @"C:\a\x.exe", new { remote = "1.1.1.1", port = 443, domain = "ornek.com", bytesOut = 2_000_000, bytesIn = 0 }, 40),
        };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), T0, T0.AddHours(1));
        Assert.Equal(3_000_000, r.Programs[@"C:\a\x.exe"].LockedBytesOut);
        Assert.Equal(6_000_000, r.Programs[@"C:\a\x.exe"].BytesOut);
        Assert.Contains(r.Findings, f => f.Title.Contains("ekran kilitliyken") || f.Title.Contains("Ekran kilitliyken"));
    }

    [Fact]
    public void Kalicilik_farki_ekleme_degisiklik_silme_bulur()
    {
        var oldList = new[] { new PrivacyWindows.Core.Persistence.PersistenceItem("run", "HKLM\\Run\\A", @"C:\Program Files\a.exe"), new("run", "HKLM\\Run\\B", @"C:\b.exe") };
        var newList = new[] { new PrivacyWindows.Core.Persistence.PersistenceItem("run", "HKLM\\Run\\A", @"C:\Users\x\AppData\Local\Temp\a.exe"), new("run", "HKLM\\Run\\C", @"C:\c.exe") };
        var d = PrivacyWindows.Core.Persistence.PersistenceDiff.Compute(oldList, newList);
        Assert.Contains(d, c => c.Kind == "persistence.changed" && c.Item.Name.EndsWith("A") && c.PreviousTarget!.EndsWith("a.exe"));
        Assert.Contains(d, c => c.Kind == "persistence.added" && c.Item.Name.EndsWith("C"));
        Assert.Contains(d, c => c.Kind == "persistence.removed" && c.Item.Name.EndsWith("B"));
    }

    [Fact]
    public void Windows_gorevinin_yalniz_damgasi_degisirse_uyari_yok_ama_hedef_ya_da_baska_gorev_degisirse_var()
    {
        const string n = @"Microsoft\Windows\SoftwareProtectionPlatform\SvcRestartTask";
        var a = new[] { new PrivacyWindows.Core.Persistence.PersistenceItem("task", n, @"C:\Windows\System32\sc.exe start sppsvc", "1|1") };
        var b = new[] { new PrivacyWindows.Core.Persistence.PersistenceItem("task", n, @"C:\Windows\System32\sc.exe start sppsvc", "2|2") };
        Assert.Empty(PrivacyWindows.Core.Persistence.PersistenceDiff.Compute(a, b));
        var hedef = new[] { new PrivacyWindows.Core.Persistence.PersistenceItem("task", n, @"C:\Users\x\AppData\Local\Temp\z.exe", "2|2") };
        Assert.Single(PrivacyWindows.Core.Persistence.PersistenceDiff.Compute(a, hedef));
        var baska = new[] { new PrivacyWindows.Core.Persistence.PersistenceItem("task", "MyTask", @"C:\Program Files\a.exe", "1|1") };
        var baska2 = new[] { new PrivacyWindows.Core.Persistence.PersistenceItem("task", "MyTask", @"C:\Program Files\a.exe", "2|2") };
        Assert.Single(PrivacyWindows.Core.Persistence.PersistenceDiff.Compute(baska, baska2));
    }

    [Fact]
    public void Gomulu_GeoIP_yuklenir_ve_bilinen_adresleri_eslestirir()
    {
        var db = PrivacyWindows.Core.Network.GeoIpDatabase.LoadDefault();
        Assert.True(db.IsLoaded);
        Assert.True(db.Count > 100_000);
        Assert.Equal("US", db.Lookup("8.8.8.8"));
        Assert.Null(db.Lookup("not-an-ip"));
        Assert.Null(db.Lookup("2001:4860:4860::8888")); // IPv6 desteklenmiyor
    }

    [Fact]
    public void GeoIP_guncelleyici_yalniz_gecerli_IPv4_satirlarini_alir_ve_adaylar_bu_ay_ile_gecen_ay()
    {
        var csv = "0.0.0.0,0.255.255.255,ZZ\n8.8.8.0,8.8.8.255,US\n2001:db8::,2001:db8::ffff,DE\nbozuk,satir\n1.0.1.0,1.0.3.255,cn\n";
        using var ms = new MemoryStream();
        using (var gz = new System.IO.Compression.GZipStream(ms, System.IO.Compression.CompressionMode.Compress, leaveOpen: true))
        using (var w = new StreamWriter(gz)) w.Write(csv);
        ms.Position = 0;
        var lines = PrivacyWindows.Core.Network.GeoIpUpdater.FilterV4(ms);
        Assert.Equal(["8.8.8.0,8.8.8.255,US", "1.0.1.0,1.0.3.255,CN"], lines);
        var c = PrivacyWindows.Core.Network.GeoIpUpdater.Candidates(new DateTime(2027, 1, 15, 0, 0, 0, DateTimeKind.Utc));
        Assert.EndsWith("dbip-country-lite-2027-01.csv.gz", c[0].AbsoluteUri);
        Assert.EndsWith("dbip-country-lite-2026-12.csv.gz", c[1].AbsoluteUri);
        Assert.All(c, u => Assert.Equal("https", u.Scheme));
    }

    [Fact]
    public void Kalicilik_gecici_klasorde_UYARI_normal_konumda_Dikkat()
    {
        EvidenceEvent P(string kind, string name, string target) => Ev(kind, name, new { type = "run", name, target, previousTarget = (string?)null });
        var evs = new[]
        {
            P("persistence.added", "HKU\\s\\Run\\Evil", "\"C:\\Users\\a\\AppData\\Local\\Temp\\evil.exe\" -x"),
            P("persistence.added", "HKLM\\Run\\App", "\"C:\\Program Files\\App\\app.exe\""),
        };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), T0, T0.AddHours(1));
        Assert.Contains(r.Findings, f => f.Severity == Severity.Uyari && f.Title.Contains("Evil"));
        Assert.Contains(r.Findings, f => f.Severity == Severity.Dikkat && f.Title.Contains("App"));
        Assert.Equal(@"C:\Users\a\AppData\Local\Temp\evil.exe", ActivityAnalyzer.ExtractExe("\"C:\\Users\\a\\AppData\\Local\\Temp\\evil.exe\" -x"));
    }

    [Fact]
    public void Duyarli_olmayan_yetenek_gece_bulgusu_uretmez()
    {
        var night = new DateTime(2026, 12, 8, 3, 0, 0, DateTimeKind.Utc);
        var evs = new[] { Access("privacy.access.start", "documentsLibrary", night, night) };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), night.AddHours(-1), night.AddHours(1), Utc);
        Assert.DoesNotContain(r.Findings, f => f.Title.Contains("gece saatlerinde"));
    }

    [Fact]
    public void Sdk_tarayici_klasordeki_bilinen_kutuphaneleri_dosya_adindan_bulur()
    {
        var dir = Path.Combine(Path.GetTempPath(), "pw-sdk-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "app.exe"), "x");
            File.WriteAllText(Path.Combine(dir, "Sentry.dll"), "x");
            File.WriteAllText(Path.Combine(dir, "Microsoft.ApplicationInsights.dll"), "x");
            File.WriteAllText(Path.Combine(dir, "readme.txt"), "x");
            var hits = SdkScanner.Scan(Path.Combine(dir, "app.exe"));
            Assert.Contains(hits, h => h.Product == "Sentry");
            Assert.Contains(hits, h => h.Product.Contains("Application Insights"));
            Assert.Equal(2, hits.Count);
        }
        finally { Directory.Delete(dir, true); }
        Assert.Empty(SdkScanner.Scan(@"C:\olmayan\klasor\x.exe"));
    }

    [Fact]
    public void Kendi_dosyamizin_guncellenmesi_yalnizca_bilgidir()
    {
        var h = new[] { SigEv(@"C:\Program Files\PrivacyWindows\PrivacyWindows.Service.exe", SignatureStatus.Unsigned, null, "aa", -600),
                        SigEv(@"C:\Program Files\PrivacyWindows\PrivacyWindows.Service.exe", SignatureStatus.Unsigned, null, "bb", 5) };
        var f = ActivityAnalyzer.SignatureChanges(h, T0, T0.AddHours(1));
        Assert.Single(f);
        Assert.Equal(Severity.Bilgi, f[0].Severity);
    }

    [Fact]
    public void Guvenilir_program_bulgulari_Bilgiye_iner_imza_degisimi_inmez()
    {
        var night = new DateTime(2026, 12, 8, 3, 0, 0, DateTimeKind.Utc);
        var evs = new[] { Access("privacy.access.start", "microphone", night, night) };
        var trusted = new AnalysisOptions { Zone = TimeZoneInfo.Utc, TrustedPrograms = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { @"C:\a\x.exe" } };
        var r = ActivityAnalyzer.Analyze(evs, new Dictionary<string, ImageSignature>(), night.AddHours(-1), night.AddHours(1), trusted);
        Assert.DoesNotContain(r.Findings, f => f.Severity != Severity.Bilgi);
        Assert.Contains(r.Findings, f => f.Title.StartsWith("(güvenilir)"));
        Assert.True(r.Programs[@"C:\a\x.exe"].Trusted);
        Assert.Equal(0, r.Programs[@"C:\a\x.exe"].Risk.Score);
        // Kayıt yine tam: oturum programda duruyor
        Assert.Single(r.Programs[@"C:\a\x.exe"].Access);
    }

    [Fact]
    public void Guvenilir_ayari_kaydedilir_ve_yol_buyuk_kucuk_harf_duyarsizdir()
    {
        var s = new PrivacyWindows.Core.Settings.UserSettings();
        s.SetTrusted(@"C:\A\x.exe", true);
        Assert.True(s.IsTrusted(@"c:\a\X.EXE"));
        Assert.Contains(@"c:\a\x.exe", s.ToAnalysisOptions().TrustedPrograms);
        s.SetTrusted(@"c:\a\x.exe", false);
        Assert.False(s.IsTrusted(@"C:\A\x.exe"));
    }

    [Fact]
    public void Kurulu_yazilimin_klasorundeki_exeler_bulunur_kaldirici_atlanir()
    {
        var dir = Path.Combine(Path.GetTempPath(), "pw-inv-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(dir, "Alt"));
        try
        {
            File.WriteAllText(Path.Combine(dir, "unins000.exe"), "x");
            File.WriteAllText(Path.Combine(dir, "Alt", "Uygulama.exe"), "x");
            var list = PrivacyWindows.Core.Inventory.SystemInventory.FindExecutables([new PrivacyWindows.Core.Inventory.InstalledProgram("Deneme", "", "", null, dir)]);
            Assert.Single(list);
            Assert.EndsWith("Uygulama.exe", list[0].Exe);
        }
        finally { Directory.Delete(dir, true); }
    }
}
