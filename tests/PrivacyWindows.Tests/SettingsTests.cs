using PrivacyWindows.Core.Analysis;
using PrivacyWindows.Core.Settings;
using PrivacyWindows.Core.Signatures;

namespace PrivacyWindows.Tests;

/// <summary>Kullanıcı ayarları ve günlük özet.</summary>
public sealed class SettingsTests
{
    private static string Tmp() => Path.Combine(Path.GetTempPath(), "pw-settings-" + Guid.NewGuid().ToString("N"), "settings.json");

    [Fact]
    public void Kaydet_yukle_gidis_donus()
    {
        var path = Tmp();
        try
        {
            var s = new UserSettings { NightStartHour = 22, NightEndHour = 7, NotifyAccess = false, DailySummaryHour = 8 };
            Assert.True(s.Save(path));
            var r = UserSettings.Load(path);
            Assert.Equal(22, r.NightStartHour);
            Assert.Equal(7, r.NightEndHour);
            Assert.False(r.NotifyAccess);
            Assert.Equal(8, r.DailySummaryHour);
        }
        finally { Directory.Delete(Path.GetDirectoryName(path)!, true); }
    }

    [Fact]
    public void Bozuk_ya_da_olmayan_dosya_varsayilan_verir()
    {
        var path = Tmp();
        Assert.True(UserSettings.Load(path).NightRuleEnabled);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, "{ bozuk json");
        try { Assert.Equal(6, UserSettings.Load(path).NightEndHour); }
        finally { Directory.Delete(Path.GetDirectoryName(path)!, true); }
    }

    [Fact]
    public void Bildirim_suzgeci_ayarlara_uyar()
    {
        var s = new UserSettings { NotifyAccess = true, NotifyAccessOnlyWhenSuspicious = true, NotifyAlerts = false };
        Assert.False(s.ShouldNotify("privacy.access.start", suspicious: false));
        Assert.True(s.ShouldNotify("privacy.access.start", suspicious: true));
        Assert.False(s.ShouldNotify("alert.chain"));
        Assert.True(s.ShouldNotify("service.stop"));
    }

    [Fact]
    public void Gunluk_ozet_uyari_sayisini_basliga_yazar()
    {
        var r = new ActivityReport { FromUtc = DateTime.UtcNow.AddDays(-1), ToUtc = DateTime.UtcNow };
        r.Findings.Add(new Finding(Severity.Uyari, "x", "y", null, null));
        var (title, text) = DailySummary.Build(r);
        Assert.Contains("1 UYARI", title);
        Assert.Contains("Son 24 saat", text);
        var (t2, _) = DailySummary.Build(new ActivityReport());
        Assert.Contains("sorun yok", t2);
    }
}

/// <summary>Envanter okuyucusu (bu bilgisayarın kayıt defterinde duman testi; Windows gerekir).</summary>
[System.Runtime.Versioning.SupportedOSPlatform("windows")]
public sealed class InventoryTests
{
    [Fact]
    public void Kurulu_yazilimlar_ve_izinler_okunur()
    {
        var progs = PrivacyWindows.Core.Inventory.SystemInventory.ReadInstalledPrograms();
        var perms = PrivacyWindows.Core.Inventory.SystemInventory.ReadPermissions();
        Assert.NotNull(progs);
        Assert.NotNull(perms);
        Assert.All(perms, p => Assert.False(string.IsNullOrEmpty(p.Capability)));
    }

    [Theory]
    [InlineData("20260131", true)]
    [InlineData("2026-01-31", false)]
    [InlineData(null, false)]
    public void Kurulum_tarihi_ayristirilir(string? s, bool ok) =>
        Assert.Equal(ok, PrivacyWindows.Core.Inventory.SystemInventory.ParseDate(s) is not null);
}
