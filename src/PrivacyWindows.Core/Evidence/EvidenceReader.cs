using Microsoft.Data.Sqlite;

namespace PrivacyWindows.Core.Evidence;

/// <summary>
/// Kanıt defterini <b>salt-okur</b> açar: tepsi/panel gibi arayüzler servisin yazdığı defteri
/// buradan okur. Bu sınıf hiçbir koşulda yazmaz (bağlantı Mode=ReadOnly), böylece arayüzdeki
/// bir hata zinciri bozamaz. Servis yazarken de okunabilir (WAL).
/// </summary>
public sealed class EvidenceReader : IDisposable
{
    private readonly SqliteConnection _connection;

    /// <summary>Defteri salt-okur açar. Dosya yoksa ya da okunamıyorsa SqliteException fırlatır.</summary>
    /// <param name="databasePath">evidence.db yolu.</param>
    public EvidenceReader(string databasePath)
    {
        if (!File.Exists(databasePath))
            throw new FileNotFoundException("Kanıt defteri bulunamadı.", databasePath);
        _connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadOnly,
            Pooling = false
        }.ToString());
        _connection.Open();
        // Okuma kilit beklerse hemen hata vermesin (servis o an yazıyor olabilir).
        using var pragma = _connection.CreateCommand();
        pragma.CommandText = "PRAGMA busy_timeout=3000;";
        pragma.ExecuteNonQuery();
    }

    /// <summary>
    /// Kayıtları yeniden eskiye okur.
    /// </summary>
    /// <param name="limit">En fazla kaç kayıt.</param>
    /// <param name="kindPrefixes">Yalnızca bu öneklerle başlayan türler (ör. "privacy.", "net."); null/boş = hepsi.</param>
    /// <param name="search">Kaynak ya da içerikte geçen metin (büyük/küçük harf duyarsız); null = filtre yok.</param>
    /// <param name="beforeId">Yalnızca bu id'den küçük kayıtlar (sayfalama); null = en yeniden başla.</param>
    public List<EvidenceEvent> ReadRecent(int limit, IReadOnlyList<string>? kindPrefixes = null,
        string? search = null, long? beforeId = null)
    {
        using var cmd = _connection.CreateCommand();
        var where = new List<string>();
        if (kindPrefixes is { Count: > 0 })
        {
            var ors = new List<string>();
            for (var i = 0; i < kindPrefixes.Count; i++)
            {
                // GLOB büyük/küçük harf duyarlı ve ix_evidence_kind indeksini kullanabilir.
                ors.Add($"kind GLOB $k{i}");
                cmd.Parameters.AddWithValue($"$k{i}", EscapeGlob(kindPrefixes[i]) + "*");
            }
            where.Add("(" + string.Join(" OR ", ors) + ")");
        }
        if (!string.IsNullOrWhiteSpace(search))
        {
            where.Add("(source LIKE $q ESCAPE '\\' OR payload LIKE $q ESCAPE '\\' OR kind LIKE $q ESCAPE '\\')");
            cmd.Parameters.AddWithValue("$q", "%" + EscapeLike(search.Trim()) + "%");
        }
        if (beforeId is not null)
        {
            where.Add("id < $before");
            cmd.Parameters.AddWithValue("$before", beforeId.Value);
        }
        cmd.CommandText = "SELECT id, ts_ticks, kind, source, payload, prev_hash, hash FROM evidence"
            + (where.Count > 0 ? " WHERE " + string.Join(" AND ", where) : "")
            + " ORDER BY id DESC LIMIT $limit";
        cmd.Parameters.AddWithValue("$limit", limit);
        return ReadEvents(cmd);
    }

    /// <summary>
    /// Verilen id'den sonra eklenen kayıtları eskiden yeniye okur (yeni olay bildirimi için).
    /// </summary>
    /// <param name="afterId">Bu id'den büyük kayıtlar.</param>
    /// <param name="limit">En fazla kaç kayıt.</param>
    public List<EvidenceEvent> ReadAfter(long afterId, int limit = 1000)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT id, ts_ticks, kind, source, payload, prev_hash, hash FROM evidence WHERE id > $after ORDER BY id LIMIT $limit";
        cmd.Parameters.AddWithValue("$after", afterId);
        cmd.Parameters.AddWithValue("$limit", limit);
        return ReadEvents(cmd);
    }

    /// <summary>
    /// Belirli bir andan bu yana olan kayıtları okur (analiz için). Yalnızca verilen türler alınır;
    /// böylece 7 günlük dönemde bile bellek ve süre makul kalır.
    /// </summary>
    /// <param name="sinceUtc">Bu andan itibaren.</param>
    /// <param name="kinds">Tam tür adları (ör. "net.flow") ya da sonu '*' olan önekler (ör. "alert.*").</param>
    public List<EvidenceEvent> ReadSince(DateTime sinceUtc, IReadOnlyList<string> kinds)
    {
        using var cmd = _connection.CreateCommand();
        var ors = new List<string>();
        for (var i = 0; i < kinds.Count; i++)
        {
            var k = kinds[i];
            if (k.EndsWith('*')) { ors.Add($"kind GLOB $k{i}"); cmd.Parameters.AddWithValue($"$k{i}", EscapeGlob(k[..^1]) + "*"); }
            else { ors.Add($"kind = $k{i}"); cmd.Parameters.AddWithValue($"$k{i}", k); }
        }
        cmd.CommandText = "SELECT id, ts_ticks, kind, source, payload, prev_hash, hash FROM evidence WHERE ts_ticks >= $since"
            + (ors.Count > 0 ? " AND (" + string.Join(" OR ", ors) + ")" : "") + " ORDER BY id";
        cmd.Parameters.AddWithValue("$since", sinceUtc.ToUniversalTime().Ticks);
        return ReadEvents(cmd);
    }

    /// <summary>
    /// Her exe için en son "image.signature" kaydını okur (yola göre, büyük/küçük harf duyarsız).
    /// İmza kaydı yol başına bir kez yazıldığı için dönem dışındaki kayıtlar da gerekir.
    /// </summary>
    public Dictionary<string, Signatures.ImageSignature> LatestSignatures()
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT source, payload FROM evidence WHERE id IN (SELECT MAX(id) FROM evidence WHERE kind = 'image.signature' GROUP BY source)";
        using var r = cmd.ExecuteReader();
        var d = new Dictionary<string, Signatures.ImageSignature>(StringComparer.OrdinalIgnoreCase);
        while (r.Read())
            if (Signatures.ImageSignature.FromPayload(r.GetString(1)) is { } sig) d[r.GetString(0)] = sig;
        return d;
    }

    /// <summary>
    /// Tüm "image.signature" kayıtlarını (eskiden yeniye) okur. Bir dosya değişince yeni kayıt yazıldığı için bu geçmiş,
    /// "güncelleme sonrası imzacı/hash değişti mi" analizinin girdisidir. Kayıt sayısı dosya sayısıyla orantılıdır (binler), olay yığını değil.
    /// </summary>
    public List<EvidenceEvent> ReadAllSignatureEvents()
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT id, ts_ticks, kind, source, payload, prev_hash, hash FROM evidence WHERE kind = 'image.signature' ORDER BY id";
        return ReadEvents(cmd);
    }

    /// <summary>
    /// Davranış profili girdisi: bir zaman aralığında her programın "çalışmaya başlama" sayısını UTC saat dilimi
    /// (0–23) başına toplar. Toplama SQL'de yapılır; ham süreç kayıtları belleğe alınmaz.
    /// </summary>
    /// <param name="fromUtc">Aralık başı.</param>
    /// <param name="toUtc">Aralık sonu.</param>
    /// <returns>Program yolu → 24 elemanlı UTC saat sayacı.</returns>
    public Dictionary<string, int[]> ProcessStartHours(DateTime fromUtc, DateTime toUtc)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT source, (ts_ticks / 36000000000) % 24 AS h, COUNT(*) FROM evidence "
            + "WHERE kind = 'process.start' AND ts_ticks >= $a AND ts_ticks < $b GROUP BY source, h";
        cmd.Parameters.AddWithValue("$a", fromUtc.ToUniversalTime().Ticks);
        cmd.Parameters.AddWithValue("$b", toUtc.ToUniversalTime().Ticks);
        using var r = cmd.ExecuteReader();
        var d = new Dictionary<string, int[]>(StringComparer.OrdinalIgnoreCase);
        while (r.Read())
        {
            var src = r.GetString(0);
            if (!d.TryGetValue(src, out var bins)) d[src] = bins = new int[24];
            bins[(int)r.GetInt64(1)] += (int)r.GetInt64(2);
        }
        return d;
    }

    /// <summary>Son kaydın id'si ve zamanı; defter boşsa null.</summary>
    public (long Id, DateTime TimestampUtc)? Last()
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT id, ts_ticks FROM evidence ORDER BY id DESC LIMIT 1";
        using var r = cmd.ExecuteReader();
        return r.Read() ? (r.GetInt64(0), new DateTime(r.GetInt64(1), DateTimeKind.Utc)) : null;
    }

    /// <summary>Verilen türdeki son kaydın zamanı (ör. son "service.heartbeat"); yoksa null.</summary>
    public DateTime? LastOfKind(string kind)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT ts_ticks FROM evidence WHERE kind = $kind ORDER BY id DESC LIMIT 1";
        cmd.Parameters.AddWithValue("$kind", kind);
        var v = cmd.ExecuteScalar();
        return v is long t ? new DateTime(t, DateTimeKind.Utc) : null;
    }

    /// <summary>Belirli bir andan bu yana tür başına kayıt sayısı (özet ekranı için).</summary>
    public Dictionary<string, long> CountByKindSince(DateTime sinceUtc)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT kind, COUNT(*) FROM evidence WHERE ts_ticks >= $since GROUP BY kind";
        cmd.Parameters.AddWithValue("$since", sinceUtc.ToUniversalTime().Ticks);
        using var r = cmd.ExecuteReader();
        var d = new Dictionary<string, long>();
        while (r.Read()) d[r.GetString(0)] = r.GetInt64(1);
        return d;
    }

    /// <summary>Verilen andan ESKİ kayıt sayısı (arşivleme önizlemesi için).</summary>
    public long CountBefore(DateTime utc)
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM evidence WHERE ts_ticks < $t";
        cmd.Parameters.AddWithValue("$t", utc.ToUniversalTime().Ticks);
        return (long)cmd.ExecuteScalar()!;
    }

    /// <summary>Defterdeki en eski kaydın zamanı; boşsa null.</summary>
    public DateTime? Oldest()
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT ts_ticks FROM evidence ORDER BY id LIMIT 1";
        return cmd.ExecuteScalar() is long t ? new DateTime(t, DateTimeKind.Utc) : null;
    }

    /// <summary>Toplam kayıt sayısı.</summary>
    public long Count()
    {
        using var cmd = _connection.CreateCommand();
        cmd.CommandText = "SELECT COUNT(*) FROM evidence";
        return (long)cmd.ExecuteScalar()!;
    }

    /// <summary>
    /// Hash zincirini baştan sona doğrular (yazarla aynı algoritma).
    /// </summary>
    /// <returns>Bozulma yoksa null; varsa ilk bozuk kaydın id'si.</returns>
    public long? Verify() => EvidenceLog.VerifyChain(_connection);

    private static List<EvidenceEvent> ReadEvents(SqliteCommand cmd)
    {
        using var r = cmd.ExecuteReader();
        var list = new List<EvidenceEvent>();
        while (r.Read())
            list.Add(new EvidenceEvent(r.GetInt64(0), r.GetInt64(1), r.GetString(2), r.GetString(3),
                r.GetString(4), r.GetString(5), r.GetString(6)));
        return list;
    }

    private static string EscapeGlob(string s)
    {
        var sb = new System.Text.StringBuilder(s.Length);
        foreach (var c in s)
            if (c is '*' or '?' or '[') sb.Append('[').Append(c).Append(']'); else sb.Append(c);
        return sb.ToString();
    }

    private static string EscapeLike(string s) =>
        s.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_");

    /// <inheritdoc />
    public void Dispose() => _connection.Dispose();
}
