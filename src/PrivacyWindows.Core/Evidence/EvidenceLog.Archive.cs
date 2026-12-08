using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;

namespace PrivacyWindows.Core.Evidence;

/// <summary>"archive.seal" kaydının içeriği: hangi aralık hangi arşiv dosyasına, hangi SHA-256 ile taşındı.</summary>
/// <param name="File">Arşiv zip dosyasının adı.</param>
/// <param name="Sha256">Zip dosyasının SHA-256 değeri (hex).</param>
/// <param name="FromId">Arşivlenen ilk kaydın id'si.</param>
/// <param name="UpToId">Arşivlenen son kaydın id'si.</param>
/// <param name="UpToHash">Arşivlenen son kaydın hash'i (zincir buradan devam eder).</param>
/// <param name="FirstPrevHash">Arşivlenen ilk kaydın "önceki hash" değeri.</param>
/// <param name="Rows">Arşivlenen kayıt sayısı.</param>
/// <param name="FromUtc">İlk kaydın zamanı.</param>
/// <param name="ToUtc">Son kaydın zamanı.</param>
/// <param name="ArchiveBytes">Zip dosya boyutu.</param>
public sealed record ArchiveSeal(string File, string Sha256, long FromId, long UpToId, string UpToHash,
    string FirstPrevHash, long Rows, DateTime FromUtc, DateTime ToUtc, long ArchiveBytes)
{
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase };

    /// <summary>Kayıt içeriği (JSON).</summary>
    public string ToPayload() => JsonSerializer.Serialize(this, Json);

    /// <summary>Mühür içeriğini okur; bozuksa null.</summary>
    public static ArchiveSeal? TryParse(string payload)
    {
        try { return JsonSerializer.Deserialize<ArchiveSeal>(payload, Json); }
        catch (JsonException) { return null; }
    }
}

/// <summary>Bir arşivleme işleminin sonucu.</summary>
/// <param name="Seal">Yazılan mühür.</param>
/// <param name="DbBytesBefore">İşlemden önce defter dosyasının (WAL dahil) boyutu.</param>
/// <param name="DbBytesAfter">İşlemden sonraki boyut.</param>
public sealed record ArchiveResult(ArchiveSeal Seal, long DbBytesBefore, long DbBytesAfter);

public sealed partial class EvidenceLog
{
    /// <summary>
    /// Verilen andan eski kayıtları sıkıştırılmış bir arşiv dosyasına taşır ve zinciri mühürler.
    /// Silme değil <b>taşıma</b>dır: kayıtlar önce arşive kopyalanır (kopyalarken zincir yeniden doğrulanır; bozuk bir
    /// defter asla arşivlenip silinmez), zip'in SHA-256'sı hesaplanır, sonra TEK işlemde (1) zincire bir "archive.seal"
    /// kaydı eklenir ve (2) arşivlenen satırlar defterden kaldırılır. Mühür sayesinde kalan zincir doğrulanabilir
    /// (<see cref="Verify"/>) ve arşiv, <see cref="ArchiveVerifier"/> ile denetlenebilir. En yeni kayıt her zaman defterde kalır.
    /// Bu, defterde DELETE yapılan tek yerdir ve yalnızca servis (tek yazar) çağırmalıdır.
    /// </summary>
    /// <param name="archiveDir">Arşiv klasörü (yoksa oluşturulur).</param>
    /// <param name="cutoffUtc">Bu andan ESKİ kayıtlar arşivlenir.</param>
    /// <param name="vacuum">Bitince dosyayı küçült (VACUUM; kısa süre yazmayı bekletir).</param>
    /// <returns>Sonuç; arşivlenecek kayıt yoksa null.</returns>
    /// <exception cref="InvalidDataException">Zincir bozuksa (hiçbir şey değiştirilmez).</exception>
    public ArchiveResult? ArchiveBefore(string archiveDir, DateTime cutoffUtc, bool vacuum = true)
    {
        long firstId, cutoffId, rows, fromTicks, toTicks;
        string firstPrev, cutoffHash;
        var before = FileBytes();

        lock (_writeLock)
        {
            long? Scalar(string sql, params (string, object)[] ps)
            {
                using var c = _connection.CreateCommand();
                c.CommandText = sql;
                foreach (var (n, v) in ps) c.Parameters.AddWithValue(n, v);
                return c.ExecuteScalar() is long l ? l : null;
            }
            if (Scalar("SELECT MIN(id) FROM evidence") is not { } first) return null;
            var last = Scalar("SELECT MAX(id) FROM evidence") ?? first;
            var cut = Scalar("SELECT MAX(id) FROM evidence WHERE ts_ticks < $c", ("$c", cutoffUtc.ToUniversalTime().Ticks));
            if (cut is null) return null;
            firstId = first;
            cutoffId = Math.Min(cut.Value, last - 1); // en yeni kayıt kalsın: zincirin devam noktası
            if (cutoffId < firstId) return null;

            rows = Scalar("SELECT COUNT(*) FROM evidence WHERE id BETWEEN $a AND $b", ("$a", firstId), ("$b", cutoffId)) ?? 0;
            fromTicks = Scalar("SELECT ts_ticks FROM evidence WHERE id = $i", ("$i", firstId)) ?? 0;
            toTicks = Scalar("SELECT ts_ticks FROM evidence WHERE id = $i", ("$i", cutoffId)) ?? 0;
            using var h = _connection.CreateCommand();
            h.CommandText = "SELECT (SELECT prev_hash FROM evidence WHERE id=$a), (SELECT hash FROM evidence WHERE id=$b)";
            h.Parameters.AddWithValue("$a", firstId);
            h.Parameters.AddWithValue("$b", cutoffId);
            using (var r = h.ExecuteReader())
            {
                r.Read();
                firstPrev = r.GetString(0);
                cutoffHash = r.GetString(1);
            }
        }

        // Kopyalama kilit DIŞINDA: arşivlenen satırlar değişmez, yazıcıyı bekletmeye gerek yok.
        var (zipPath, sha, zipBytes) = BuildArchive(archiveDir, firstId, cutoffId, firstPrev, cutoffHash);
        var seal = new ArchiveSeal(Path.GetFileName(zipPath), sha, firstId, cutoffId, cutoffHash, firstPrev, rows,
            new DateTime(fromTicks, DateTimeKind.Utc), new DateTime(toTicks, DateTimeKind.Utc), zipBytes);

        lock (_writeLock)
        {
            var startHash = _lastHash;
            using var tx = _connection.BeginTransaction();
            try
            {
                AppendLocked(SealKind, "PrivacyWindows.Service", seal.ToPayload(), null, tx);
                using var del = _connection.CreateCommand();
                del.Transaction = tx;
                del.CommandText = "DELETE FROM evidence WHERE id <= $up";
                del.Parameters.AddWithValue("$up", cutoffId);
                del.ExecuteNonQuery();
                tx.Commit();
            }
            catch
            {
                _lastHash = startHash;
                throw;
            }
            if (vacuum)
            {
                using var v = _connection.CreateCommand();
                v.CommandText = "PRAGMA wal_checkpoint(TRUNCATE); VACUUM; PRAGMA wal_checkpoint(TRUNCATE);";
                v.ExecuteNonQuery();
            }
        }
        return new ArchiveResult(seal, before, FileBytes());
    }

    /// <summary>Defter dosyasının (WAL ve SHM dahil) toplam boyutu, bayt.</summary>
    public long FileBytes()
    {
        long total = 0;
        foreach (var ext in new[] { "", "-wal", "-shm" })
            try { total += new FileInfo(DatabasePath + ext).Length; } catch (IOException) { } catch (UnauthorizedAccessException) { }
        return total;
    }

    /// <summary>Defterdeki en eski kaydın zamanı; defter boşsa null.</summary>
    public DateTime? OldestTimestampUtc()
    {
        lock (_writeLock)
        {
            using var c = _connection.CreateCommand();
            c.CommandText = "SELECT ts_ticks FROM evidence ORDER BY id LIMIT 1";
            return c.ExecuteScalar() is long t ? new DateTime(t, DateTimeKind.Utc) : null;
        }
    }

    private (string ZipPath, string Sha256, long Bytes) BuildArchive(string archiveDir, long firstId, long upToId, string firstPrev, string upToHash)
    {
        Directory.CreateDirectory(archiveDir);
        var baseName = $"evidence-{firstId:D9}-{upToId:D9}";
        var tmpDb = Path.Combine(archiveDir, baseName + ".db.tmp");
        var zipPath = Path.Combine(archiveDir, baseName + ".zip");
        File.Delete(tmpDb);
        File.Delete(zipPath);
        try
        {
            using (var src = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = DatabasePath, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString()))
            using (var dst = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = tmpDb, Pooling = false }.ToString()))
            {
                src.Open();
                dst.Open();
                using (var init = dst.CreateCommand())
                {
                    init.CommandText = """
                        PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;
                        CREATE TABLE evidence (id INTEGER PRIMARY KEY, ts_ticks INTEGER NOT NULL, kind TEXT NOT NULL,
                            source TEXT NOT NULL, payload TEXT NOT NULL, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
                        """;
                    init.ExecuteNonQuery();
                }
                using var read = src.CreateCommand();
                read.CommandText = "SELECT id, ts_ticks, kind, source, payload, prev_hash, hash FROM evidence WHERE id BETWEEN $a AND $b ORDER BY id";
                read.Parameters.AddWithValue("$a", firstId);
                read.Parameters.AddWithValue("$b", upToId);
                using var r = read.ExecuteReader();
                using var tx = dst.BeginTransaction();
                using var ins = dst.CreateCommand();
                ins.Transaction = tx;
                ins.CommandText = "INSERT INTO evidence VALUES ($id,$ts,$k,$s,$p,$pv,$h)";
                foreach (var n in new[] { "$id", "$ts", "$k", "$s", "$p", "$pv", "$h" }) ins.Parameters.Add(new SqliteParameter(n, null));

                var expectedPrev = firstPrev;
                var expectedId = firstId;
                while (r.Read())
                {
                    var id = r.GetInt64(0);
                    var prev = r.GetString(5);
                    var hash = r.GetString(6);
                    var recomputed = ComputeHash(prev, r.GetInt64(1), r.GetString(2), r.GetString(3), r.GetString(4));
                    if (id != expectedId || prev != expectedPrev || hash != recomputed)
                        throw new InvalidDataException($"Zincir {id}. kayıtta bozuk; arşivleme durduruldu, hiçbir kayıt silinmedi.");
                    expectedPrev = hash;
                    expectedId++;
                    for (var i = 0; i < 7; i++) ins.Parameters[i].Value = r.GetValue(i);
                    ins.ExecuteNonQuery();
                }
                if (expectedId - 1 != upToId || expectedPrev != upToHash)
                    throw new InvalidDataException("Arşivlenecek aralık beklenenle uyuşmuyor; arşivleme durduruldu.");
                tx.Commit();
            }

            using (var z = ZipFile.Open(zipPath, ZipArchiveMode.Create))
                z.CreateEntryFromFile(tmpDb, baseName + ".db", CompressionLevel.SmallestSize);
            string sha;
            using (var fs = File.OpenRead(zipPath)) sha = Convert.ToHexStringLower(SHA256.HashData(fs));
            return (zipPath, sha, new FileInfo(zipPath).Length);
        }
        catch
        {
            File.Delete(zipPath); // yarım arşiv bırakma
            throw;
        }
        finally { File.Delete(tmpDb); }
    }
}
