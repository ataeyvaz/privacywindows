using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Tests;

public sealed class EvidenceReaderTests : IDisposable
{
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"pw-reader-{Guid.NewGuid():N}.db");

    [Fact]
    public void Yazar_acikken_okur_okur_ve_zinciri_dogrular()
    {
        using var log = new EvidenceLog(_dbPath);
        log.Append("privacy.access.start", @"C:\a\cam.exe", """{"capability":"webcam","app":"C:#a#cam.exe"}""");
        log.Append("net.flow", @"C:\a\x.exe", """{"remote":"1.2.3.4","port":443,"bytesOut":2048,"bytesIn":10}""");
        using var reader = new EvidenceReader(_dbPath);
        Assert.Equal(2, reader.Count());
        Assert.Null(reader.Verify());
        Assert.Equal("net.flow", reader.ReadRecent(10)[0].Kind); // yeniden eskiye
    }

    [Fact]
    public void Tur_oneki_ve_arama_suzer()
    {
        using var log = new EvidenceLog(_dbPath);
        log.Append("privacy.access.start", "a", "{}");
        log.Append("net.flow", "chrome.exe", """{"domain":"ornek.com"}""");
        log.Append("dns.query", "b", "{}");
        using var reader = new EvidenceReader(_dbPath);
        Assert.Single(reader.ReadRecent(10, ["privacy."]));
        Assert.Equal(2, reader.ReadRecent(10, ["net.", "dns."]).Count);
        Assert.Single(reader.ReadRecent(10, null, "ORNEK.com"));
        Assert.Empty(reader.ReadRecent(10, null, "100%_yok"));
    }

    [Fact]
    public void ReadAfter_yalnizca_yenileri_eskiden_yeniye_verir()
    {
        using var log = new EvidenceLog(_dbPath);
        for (var i = 0; i < 4; i++) log.Append("k", "s", "{}");
        using var reader = new EvidenceReader(_dbPath);
        Assert.Equal([3L, 4L], reader.ReadAfter(2).Select(e => e.Id));
    }

    [Fact]
    public void Okur_degistirilen_kaydi_yakalar_ve_yazamaz()
    {
        using (var log = new EvidenceLog(_dbPath)) { log.Append("a", "s", "{}"); log.Append("b", "s", "{}"); }
        using (var c = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={_dbPath};Pooling=False"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "UPDATE evidence SET payload='{\"sahte\":1}' WHERE id=2";
            cmd.ExecuteNonQuery();
        }
        using var reader = new EvidenceReader(_dbPath);
        Assert.Equal(2, reader.Verify());
    }

    [Fact]
    public void Ozet_okunur_turkce_uretir_ve_bozuk_icerikte_cokmez()
    {
        EvidenceEvent Make(string kind, string src, string payload) => new(1, DateTime.UtcNow.Ticks, kind, src, payload, "", "");
        Assert.Contains("kamerayı", EventSummary.Describe(Make("privacy.access.start", "x", """{"capability":"webcam","app":"C:#Apps#cam.exe"}""")));
        Assert.Contains("cam.exe", EventSummary.Describe(Make("privacy.access.start", "x", """{"capability":"webcam","app":"C:#Apps#cam.exe"}""")));
        Assert.Contains("2 KB", EventSummary.Describe(Make("net.flow", @"C:\a\x.exe", """{"remote":"1.2.3.4","port":443,"bytesOut":2048,"bytesIn":0}""")));
        Assert.Equal("net.flow", EventSummary.Describe(Make("net.flow", "x", "bozuk{")));
        Assert.True(EventSummary.IsAlert(Make("service.stop", "x", "{}")));
        Assert.False(EventSummary.IsAlert(Make("service.heartbeat", "x", "{}")));
    }

    public void Dispose()
    {
        foreach (var ext in new[] { "", "-wal", "-shm" })
            try { File.Delete(_dbPath + ext); } catch { }
    }
}
