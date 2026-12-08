using Microsoft.Data.Sqlite;
using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Tests;

public sealed class ArchiveTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), $"pw-arch-{Guid.NewGuid():N}");
    private string Db => Path.Combine(_dir, "evidence.db");
    private string Arch => Path.Combine(_dir, "archive");
    private static readonly DateTime Now = new(2026, 12, 8, 12, 0, 0, DateTimeKind.Utc);

    public ArchiveTests() => Directory.CreateDirectory(_dir);

    private EvidenceLog Fill(int oldCount, int newCount)
    {
        var log = new EvidenceLog(Db);
        for (var i = 0; i < oldCount; i++) log.Append("process.start", "a.exe", $"{{\"i\":{i}}}", Now.AddDays(-60).AddMinutes(i));
        for (var i = 0; i < newCount; i++) log.Append("net.flow", "b.exe", $"{{\"i\":{i}}}", Now.AddDays(-1).AddMinutes(i));
        return log;
    }

    [Fact]
    public void Eski_kayitlar_arsivlenir_zincir_muhurle_saglam_kalir()
    {
        using var log = Fill(50, 20);
        var res = log.ArchiveBefore(Arch, Now.AddDays(-30));
        Assert.NotNull(res);
        Assert.Equal(50, res!.Seal.Rows);
        Assert.Equal(1, res.Seal.FromId);
        Assert.Equal(50, res.Seal.UpToId);
        Assert.True(File.Exists(Path.Combine(Arch, res.Seal.File)));
        Assert.Null(log.Verify());                       // kalan zincir mühürle doğrulanır
        using var reader = new EvidenceReader(Db);
        Assert.Equal(20 + 1, reader.Count());            // 20 yeni + 1 mühür
        Assert.Null(reader.Verify());
        Assert.Equal("archive.seal", reader.ReadRecent(1)[0].Kind);

        log.Append("x", "y", "{}");                      // arşivden sonra yazmaya devam: zincir sürer
        Assert.Null(log.Verify());
        Assert.All(ArchiveVerifier.Verify(Db, Arch), c => Assert.True(c.Ok, c.Message));
    }

    [Fact]
    public void Arsivlenecek_kayit_yoksa_null_ve_en_yeni_kayit_hep_kalir()
    {
        using var log = Fill(0, 5);
        Assert.Null(log.ArchiveBefore(Arch, Now.AddDays(-30)));
        using var log2 = new EvidenceLog(Path.Combine(_dir, "b.db"));
        log2.Append("a", "s", "{}", Now.AddDays(-90));
        Assert.Null(log2.ArchiveBefore(Arch, Now)); // tek kayıt: zincirin devam noktası, taşınamaz
        Assert.Null(log2.Verify());
    }

    [Fact]
    public void Ikinci_arsiv_birincisine_baglanir()
    {
        using var log = Fill(30, 10);
        log.ArchiveBefore(Arch, Now.AddDays(-30));
        for (var i = 0; i < 15; i++) log.Append("net.flow", "c.exe", "{}", Now.AddDays(-45).AddMinutes(i)); // eski damgalı yeni kayıtlar
        var second = log.ArchiveBefore(Arch, Now.AddDays(-30));
        Assert.NotNull(second);
        Assert.Null(log.Verify());
        var checks = ArchiveVerifier.Verify(Db, Arch);
        Assert.Equal(2, checks.Count);
        Assert.All(checks, c => Assert.True(c.Ok, c.Message));
    }

    [Fact]
    public void Bozuk_defter_arsivlenmez_ve_hicbir_sey_silinmez()
    {
        using (var log = Fill(20, 5)) { }
        using (var c = new SqliteConnection($"Data Source={Db};Pooling=False"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "UPDATE evidence SET payload='{\"sahte\":1}' WHERE id=5";
            cmd.ExecuteNonQuery();
        }
        using var log2 = new EvidenceLog(Db);
        Assert.Throws<InvalidDataException>(() => log2.ArchiveBefore(Arch, Now.AddDays(-30)));
        using var reader = new EvidenceReader(Db);
        Assert.Equal(25, reader.Count());
        Assert.False(Directory.Exists(Arch) && Directory.GetFiles(Arch, "*.zip").Length > 0);
    }

    [Fact]
    public void Arsiv_dosyasi_kurcalanirsa_veya_silinirse_yakalanir()
    {
        using var log = Fill(40, 10);
        var res = log.ArchiveBefore(Arch, Now.AddDays(-30))!;
        var zip = Path.Combine(Arch, res.Seal.File);
        var bytes = File.ReadAllBytes(zip);
        bytes[bytes.Length / 2] ^= 0xFF;
        File.WriteAllBytes(zip, bytes);
        Assert.Contains(ArchiveVerifier.Verify(Db, Arch), c => !c.Ok);
        File.Delete(zip);
        Assert.Contains(ArchiveVerifier.Verify(Db, Arch), c => !c.Ok && c.Message.StartsWith("EKSİK"));
    }

    [Fact]
    public void Basindan_sessizce_silinen_kayitlar_muhursuz_oldugu_icin_yakalanir()
    {
        using (var log = Fill(10, 10)) { }
        using (var c = new SqliteConnection($"Data Source={Db};Pooling=False"))
        {
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = "DELETE FROM evidence WHERE id <= 5";
            cmd.ExecuteNonQuery();
        }
        using var reader = new EvidenceReader(Db);
        Assert.Equal(6, reader.Verify());
    }

    [Fact]
    public void Istek_dosyasi_yazilir_okunur_ve_otomatik_esik_dogru()
    {
        Directory.CreateDirectory(RetentionPolicy.RequestsDir(_dir));
        var req = RetentionPolicy.RequestArchive(_dir, 3);
        Assert.Equal((3, Environment.UserName), RetentionPolicy.ParseRequest(File.ReadAllText(req)));
        Assert.Equal(RetentionPolicy.DefaultKeepDays, RetentionPolicy.ParseRequest("bozuk").KeepDays);
        Assert.Null(RetentionPolicy.AutoKeepDays(Now.AddDays(-20), Now, 1_000_000));
        Assert.Equal(30, RetentionPolicy.AutoKeepDays(Now.AddDays(-40), Now, 1_000_000));
        Assert.Equal(7, RetentionPolicy.AutoKeepDays(Now.AddDays(-10), Now, 600L * 1024 * 1024));
        Assert.Null(RetentionPolicy.AutoKeepDays(null, Now, 0));
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        try { Directory.Delete(_dir, true); } catch { }
    }
}
