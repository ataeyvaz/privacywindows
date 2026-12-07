using System.Text.Json;
using PrivacyWindows.Core.Capability;

namespace PrivacyWindows.Tests;

public sealed class ConsentDiffTests
{
    private static readonly DateTime T0 = new(2026, 12, 7, 10, 0, 0, DateTimeKind.Utc);
    private static long Ft(DateTime t) => t.ToFileTimeUtc();

    private static ConsentEntry Mic(long start, long stop, string app = @"C:\Apps\spy.exe", string? perm = "Allow") =>
        new("S-1-5-21-1", "microphone", app, false, perm, start, stop);

    private static Dictionary<string, ConsentEntry> Snap(params ConsentEntry[] entries) =>
        entries.ToDictionary(e => e.Key);

    [Fact]
    public void Kullanim_baslayinca_start_bitince_stop_yazilir()
    {
        var idle = Snap(Mic(0, 0));
        var using_ = Snap(Mic(Ft(T0), 0));
        var done = Snap(Mic(Ft(T0), Ft(T0.AddSeconds(90))));

        var c1 = ConsentDiff.Compare(idle, using_);
        Assert.Equal([ConsentDiff.KindStart], c1.Select(c => c.Kind));
        Assert.True(c1[0].Entry.InUse);

        var c2 = ConsentDiff.Compare(using_, done);
        Assert.Equal([ConsentDiff.KindStop], c2.Select(c => c.Kind));
        var payload = JsonDocument.Parse(c2[0].ToPayload()).RootElement;
        Assert.Equal(90, payload.GetProperty("durationSec").GetDouble());
        Assert.False(payload.GetProperty("inUse").GetBoolean());
    }

    [Fact]
    public void Kisa_kullanim_tek_taramada_hem_start_hem_stop_uretir()
    {
        var old = Snap(Mic(Ft(T0), Ft(T0.AddSeconds(5))));
        var now = Snap(Mic(Ft(T0.AddHours(1)), Ft(T0.AddHours(1).AddSeconds(2))));
        Assert.Equal([ConsentDiff.KindStart, ConsentDiff.KindStop], ConsentDiff.Compare(old, now).Select(c => c.Kind));
    }

    [Fact]
    public void Stop_baslangictan_kucukse_hala_kullanimda_sayilir()
    {
        var e = Mic(Ft(T0.AddHours(1)), Ft(T0));
        Assert.True(e.InUse);
        Assert.Null(e.StopUtc);
        // Yeni başlangıç: yalnızca start; eski stop değeri stop olayı üretmez.
        Assert.Equal([ConsentDiff.KindStart], ConsentDiff.Compare(Snap(Mic(Ft(T0.AddMinutes(-5)), Ft(T0))), Snap(e)).Select(c => c.Kind));
    }

    [Fact]
    public void Degisiklik_yoksa_olay_yok()
    {
        var s = Snap(Mic(Ft(T0), Ft(T0.AddSeconds(3))));
        Assert.Empty(ConsentDiff.Compare(s, Snap(Mic(Ft(T0), Ft(T0.AddSeconds(3))))));
    }

    [Fact]
    public void Izin_degisimi_ve_silinen_gecmis_kaydedilir()
    {
        var old = Snap(Mic(Ft(T0), Ft(T0.AddSeconds(3))), Mic(Ft(T0), Ft(T0.AddSeconds(3)), app: @"C:\Apps\gone.exe"));
        var now = Snap(Mic(Ft(T0), Ft(T0.AddSeconds(3)), perm: "Deny"));

        var changes = ConsentDiff.Compare(old, now);
        Assert.Contains(changes, c => c.Kind == ConsentDiff.KindPermission && c.Previous!.Permission == "Allow");
        Assert.Contains(changes, c => c.Kind == ConsentDiff.KindRemoved && c.Entry.App.EndsWith("gone.exe"));
        var p = JsonDocument.Parse(changes.First(c => c.Kind == ConsentDiff.KindPermission).ToPayload()).RootElement;
        Assert.Equal("Allow", p.GetProperty("previousPermission").GetString());
    }

    [Fact]
    public void CatchUp_yalnizca_son_gorulmeden_sonrakileri_isaretli_dondurur()
    {
        var since = T0.AddHours(1);
        var snap = Snap(
            Mic(Ft(T0), Ft(T0.AddSeconds(10)), app: "eski.exe"),
            Mic(Ft(since.AddMinutes(5)), Ft(since.AddMinutes(6)), app: "kapaliyken.exe"),
            Mic(Ft(since.AddMinutes(7)), 0, app: "suan.exe"));

        var c = ConsentDiff.CatchUp(snap, since);
        Assert.DoesNotContain(c, x => x.Entry.App == "eski.exe");
        Assert.Equal(2, c.Count(x => x.Entry.App == "kapaliyken.exe"));
        Assert.Equal([ConsentDiff.KindStart], c.Where(x => x.Entry.App == "suan.exe").Select(x => x.Kind));
        Assert.All(c, x => Assert.True(x.CatchUp));
    }

    [Fact]
    public void Baseline_yalnizca_kullanilmis_girdileri_alir()
    {
        var snap = Snap(Mic(Ft(T0), Ft(T0.AddSeconds(1))), Mic(0, 0, app: "hic.exe"));
        Assert.Single(ConsentDiff.Baseline(snap));
    }

    [Fact]
    public void NonPackaged_ad_exe_yoluna_cevrilir()
    {
        Assert.Equal(@"C:\Program Files\Google\Chrome\Application\chrome.exe",
            ConsentEntry.DecodeNonPackagedName("C:#Program Files#Google#Chrome#Application#chrome.exe"));
    }
}
