using System.IO.Compression;
using System.Security.Cryptography;
using Microsoft.Data.Sqlite;

namespace PrivacyWindows.Core.Evidence;

/// <summary>Bir arşiv dosyasının doğrulama sonucu.</summary>
/// <param name="File">Dosya adı.</param>
/// <param name="Ok">Sağlam mı?</param>
/// <param name="Message">Düz Türkçe sonuç.</param>
public sealed record ArchiveCheck(string File, bool Ok, string Message);

/// <summary>
/// Arşiv klasörünü denetler: her zip'in SHA-256'sı zincirdeki mühürle aynı mı, içindeki kayıtların hash zinciri
/// kendi içinde ve mühürdeki bilgilerle tutarlı mı, arşivler birbirine kesintisiz bağlanıyor mu, mühürde adı geçen
/// bir arşiv eksik mi. Yalnızca okur; hiçbir şeyi değiştirmez.
/// </summary>
public static class ArchiveVerifier
{
    private sealed record Inner(string File, string Sha, long FromId, long UpToId, string FirstPrev, string LastHash, bool ChainOk, string? Error, List<ArchiveSeal> Seals);

    /// <summary>Tüm arşivleri doğrular.</summary>
    /// <param name="dbPath">Ana defter yolu (mühürler buradan okunur).</param>
    /// <param name="archiveDir">Arşiv klasörü.</param>
    public static List<ArchiveCheck> Verify(string dbPath, string archiveDir)
    {
        var results = new List<ArchiveCheck>();
        var sealsByFile = new Dictionary<string, ArchiveSeal>(StringComparer.OrdinalIgnoreCase);

        using (var main = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = dbPath, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString()))
        {
            main.Open();
            foreach (var s in ReadSeals(main)) sealsByFile[s.File] = s;
        }

        var inners = new List<Inner>();
        var zips = Directory.Exists(archiveDir) ? Directory.GetFiles(archiveDir, "evidence-*.zip").OrderBy(f => f, StringComparer.OrdinalIgnoreCase).ToList() : [];
        foreach (var zip in zips)
        {
            var inner = Inspect(zip);
            inners.Add(inner);
            foreach (var s in inner.Seals) sealsByFile.TryAdd(s.File, s); // eski arşivlerin mühürleri yeni arşivlerin içindedir
        }

        Inner? prev = null;
        foreach (var inner in inners.OrderBy(i => i.FromId))
        {
            string? problem = null;
            if (!inner.ChainOk) problem = inner.Error ?? "içindeki kayıtların zinciri bozuk";
            else if (!sealsByFile.TryGetValue(inner.File, out var seal)) problem = "zincirde bu arşivi mühürleyen kayıt yok (mühürsüz/yabancı dosya)";
            else if (!seal.Sha256.Equals(inner.Sha, StringComparison.OrdinalIgnoreCase)) problem = "dosya mühürdeki SHA-256 ile uyuşmuyor (değiştirilmiş ya da bozulmuş)";
            else if (seal.FromId != inner.FromId || seal.UpToId != inner.UpToId || seal.UpToHash != inner.LastHash || seal.FirstPrevHash != inner.FirstPrev)
                problem = "içerik mühürdeki aralık/hash bilgisiyle uyuşmuyor";
            else if (prev is not null && (inner.FromId != prev.UpToId + 1 || inner.FirstPrev != prev.LastHash))
                problem = $"önceki arşivle bağlantı kopuk (beklenen başlangıç id {prev.UpToId + 1})";
            results.Add(new ArchiveCheck(inner.File, problem is null,
                problem is null ? $"sağlam (id {inner.FromId}–{inner.UpToId})" : "SORUNLU: " + problem));
            prev = inner;
        }

        foreach (var (file, seal) in sealsByFile)
            if (!inners.Any(i => i.File.Equals(file, StringComparison.OrdinalIgnoreCase)))
                results.Add(new ArchiveCheck(file, false, $"EKSİK: mühürde var (id {seal.FromId}–{seal.UpToId}, {seal.Rows:N0} kayıt) ama arşiv klasöründe yok"));
        return results;
    }

    private static List<ArchiveSeal> ReadSeals(SqliteConnection c)
    {
        var list = new List<ArchiveSeal>();
        using var cmd = c.CreateCommand();
        cmd.CommandText = "SELECT payload FROM evidence WHERE kind = $k ORDER BY id";
        cmd.Parameters.AddWithValue("$k", EvidenceLog.SealKind);
        using var r = cmd.ExecuteReader();
        while (r.Read()) if (ArchiveSeal.TryParse(r.GetString(0)) is { } s) list.Add(s);
        return list;
    }

    private static Inner Inspect(string zipPath)
    {
        var file = Path.GetFileName(zipPath);
        string sha;
        using (var fs = File.OpenRead(zipPath)) sha = Convert.ToHexStringLower(SHA256.HashData(fs));
        var tmp = Path.Combine(Path.GetTempPath(), $"pw-verify-{Guid.NewGuid():N}.db");
        try
        {
            using (var z = ZipFile.OpenRead(zipPath))
            {
                var entry = z.Entries.FirstOrDefault(e => e.Name.EndsWith(".db", StringComparison.OrdinalIgnoreCase));
                if (entry is null) return new Inner(file, sha, 0, 0, "", "", false, "zip içinde veritabanı yok", []);
                entry.ExtractToFile(tmp, overwrite: true);
            }
            using var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = tmp, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
            c.Open();
            var seals = ReadSeals(c);
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT id, ts_ticks, kind, source, payload, prev_hash, hash FROM evidence ORDER BY id";
            using var r = cmd.ExecuteReader();
            string? expectedPrev = null;
            long expectedId = 0, firstId = 0, lastId = 0;
            var firstPrev = "";
            var lastHash = "";
            while (r.Read())
            {
                var id = r.GetInt64(0);
                var prev = r.GetString(5);
                var hash = r.GetString(6);
                if (expectedPrev is null) { firstId = expectedId = id; firstPrev = expectedPrev = prev; }
                var recomputed = EvidenceLog.ComputeHashPublic(prev, r.GetInt64(1), r.GetString(2), r.GetString(3), r.GetString(4));
                if (id != expectedId || prev != expectedPrev || hash != recomputed)
                    return new Inner(file, sha, firstId, lastId, firstPrev, lastHash, false, $"{id}. kayıtta zincir bozuk", seals);
                expectedPrev = lastHash = hash;
                lastId = id;
                expectedId++;
            }
            return expectedPrev is null
                ? new Inner(file, sha, 0, 0, "", "", false, "arşiv boş", seals)
                : new Inner(file, sha, firstId, lastId, firstPrev, lastHash, true, null, seals);
        }
        catch (Exception ex) when (ex is InvalidDataException or SqliteException or IOException)
        {
            return new Inner(file, sha, 0, 0, "", "", false, "okunamadı: " + ex.Message, []);
        }
        finally { try { File.Delete(tmp); } catch (IOException) { } }
    }
}
