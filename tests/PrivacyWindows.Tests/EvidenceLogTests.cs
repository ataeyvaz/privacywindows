using Microsoft.Data.Sqlite;
using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Tests;

public sealed class EvidenceLogTests : IDisposable
{
    private readonly string _dbPath = Path.Combine(Path.GetTempPath(), $"pw-test-{Guid.NewGuid():N}.db");

    [Fact]
    public void Bos_ve_saglam_zincir_dogrulanir()
    {
        using var log = new EvidenceLog(_dbPath);
        Assert.Null(log.Verify());
        log.Append("a", "s", "{}");
        log.Append("b", "s", "{\"x\":1}");
        Assert.Null(log.Verify());
    }

    [Fact]
    public void Yeniden_acilinca_zincir_devam_eder()
    {
        using (var log = new EvidenceLog(_dbPath)) log.Append("a", "s", "{}");
        using (var log = new EvidenceLog(_dbPath))
        {
            var second = log.Append("b", "s", "{}");
            Assert.NotEqual(EvidenceLog.GenesisHash, second.PrevHash);
            Assert.Null(log.Verify());
        }
    }

    [Fact]
    public void Degistirilen_kayit_yakalanir()
    {
        using var log = new EvidenceLog(_dbPath);
        log.Append("a", "s", "{}");
        log.Append("b", "s", "{}");
        Execute("UPDATE evidence SET payload='{\"sahte\":1}' WHERE id=1");
        Assert.Equal(1, log.Verify());
    }

    [Fact]
    public void Silinen_kayit_yakalanir()
    {
        using var log = new EvidenceLog(_dbPath);
        log.Append("a", "s", "{}");
        log.Append("b", "s", "{}");
        log.Append("c", "s", "{}");
        Execute("DELETE FROM evidence WHERE id=2");
        Assert.Equal(3, log.Verify());
    }

    private void Execute(string sql)
    {
        using var c = new SqliteConnection($"Data Source={_dbPath}");
        c.Open();
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    [Fact]
    public void Son_kayit_zamani_acilista_okunur()
    {
        var t = new DateTime(2026, 12, 7, 12, 0, 0, DateTimeKind.Utc);
        using (var log = new EvidenceLog(_dbPath))
        {
            Assert.Null(log.LastTimestampAtOpenUtc);
            log.Append("a", "s", "{}", t);
        }
        using (var log = new EvidenceLog(_dbPath))
        {
            Assert.Equal(t, log.LastTimestampAtOpenUtc);
            log.Append("b", "s", "{}");
            Assert.Equal(t, log.LastTimestampAtOpenUtc); // açılıştaki değer sabit kalır
        }
    }

    [Fact]
    public void Toplu_ekleme_zinciri_korur()
    {
        using var log = new EvidenceLog(_dbPath);
        log.Append("a", "s", "{}");
        Assert.Equal(3, log.AppendBatch([("b", "s", "{}"), ("c", "s", "{}"), ("d", "s", "{}")]));
        log.Append("e", "s", "{}");
        Assert.Null(log.Verify());
        Assert.Equal(0, log.AppendBatch([]));
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        foreach (var f in new[] { _dbPath, _dbPath + "-wal", _dbPath + "-shm" })
            if (File.Exists(f)) File.Delete(f);
    }
}
