using System.Security.Cryptography;
using System.Text;
using Microsoft.Data.Sqlite;

namespace PrivacyWindows.Core.Evidence;

/// <summary>
/// Yerel SQLite üzerinde, hash zinciriyle korunan, yalnızca ekleme yapılan kanıt defteri.
/// Hiçbir veri cihaz dışına çıkmaz. Kayıtlar güncellenmez ve silinmez;
/// <see cref="Verify"/> zincirin bozulup bozulmadığını denetler.
/// </summary>
public sealed class EvidenceLog : IDisposable
{
    /// <summary>İlk kaydın "önceki hash" değeri.</summary>
    public const string GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000";

    private readonly SqliteConnection _connection;
    private readonly Lock _writeLock = new();
    private string _lastHash = GenesisHash;

    /// <summary>
    /// Veritabanını açar (yoksa oluşturur) ve son hash'i belleğe alır.
    /// </summary>
    /// <param name="databasePath">SQLite dosya yolu.</param>
    public EvidenceLog(string databasePath)
    {
        _connection = new SqliteConnection($"Data Source={databasePath}");
        _connection.Open();

        using var pragma = _connection.CreateCommand();
        // WAL: servis yazarken arayüz aynı anda okuyabilsin; FULL: elektrik kesilse de kayıt kaybolmasın.
        pragma.CommandText = "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;";
        pragma.ExecuteNonQuery();

        using var create = _connection.CreateCommand();
        create.CommandText = """
            CREATE TABLE IF NOT EXISTS evidence (
                id         INTEGER PRIMARY KEY,
                ts_ticks   INTEGER NOT NULL,
                kind       TEXT    NOT NULL,
                source     TEXT    NOT NULL,
                payload    TEXT    NOT NULL,
                prev_hash  TEXT    NOT NULL,
                hash       TEXT    NOT NULL
            );
            CREATE INDEX IF NOT EXISTS ix_evidence_ts ON evidence(ts_ticks);
            CREATE INDEX IF NOT EXISTS ix_evidence_kind ON evidence(kind);
            """;
        create.ExecuteNonQuery();

        using var last = _connection.CreateCommand();
        last.CommandText = "SELECT hash, ts_ticks FROM evidence ORDER BY id DESC LIMIT 1";
        using var reader = last.ExecuteReader();
        if (reader.Read())
        {
            _lastHash = reader.GetString(0);
            LastTimestampAtOpenUtc = new DateTime(reader.GetInt64(1), DateTimeKind.Utc);
        }
    }

    /// <summary>
    /// Defter açıldığında var olan son kaydın zamanı (servisin en son "görüldüğü" an).
    /// Defter boşsa null (ilk kurulum). İzleyiciler bunu, servis kapalıyken olanları bulmak için kullanır.
    /// </summary>
    public DateTime? LastTimestampAtOpenUtc { get; }

    /// <summary>
    /// Deftere yeni bir olay ekler ve zincire bağlar. İş parçacığı güvenlidir.
    /// </summary>
    public EvidenceEvent Append(string kind, string source, string payload, DateTime? timestampUtc = null)
    {
        lock (_writeLock) return AppendLocked(kind, source, payload, timestampUtc, null);
    }

    /// <summary>
    /// Birden çok olayı tek işlemde (transaction) ekler: diske tek seferde yazılır, zincir sırası korunur.
    /// Ağ akışı özetleri gibi toplu kayıtlar için kullanılır. İşlem yarıda kalırsa hiçbiri yazılmaz.
    /// </summary>
    /// <returns>Eklenen kayıt sayısı.</returns>
    public int AppendBatch(IReadOnlyList<(string Kind, string Source, string Payload)> events, DateTime? timestampUtc = null)
    {
        if (events.Count == 0) return 0;
        lock (_writeLock)
        {
            var startHash = _lastHash;
            using var tx = _connection.BeginTransaction();
            try
            {
                foreach (var (kind, source, payload) in events)
                    AppendLocked(kind, source, payload, timestampUtc, tx);
                tx.Commit();
            }
            catch
            {
                _lastHash = startHash; // geri alınan kayıtların hash'i zincire girmesin
                throw;
            }
            return events.Count;
        }
    }

    private EvidenceEvent AppendLocked(string kind, string source, string payload, DateTime? timestampUtc, SqliteTransaction? tx)
    {
        var ticks = (timestampUtc ?? DateTime.UtcNow).ToUniversalTime().Ticks;
        {
            var hash = ComputeHash(_lastHash, ticks, kind, source, payload);
            using var insert = _connection.CreateCommand();
            insert.Transaction = tx;
            insert.CommandText = """
                INSERT INTO evidence (ts_ticks, kind, source, payload, prev_hash, hash)
                VALUES ($ts, $kind, $source, $payload, $prev, $hash);
                SELECT last_insert_rowid();
                """;
            insert.Parameters.AddWithValue("$ts", ticks);
            insert.Parameters.AddWithValue("$kind", kind);
            insert.Parameters.AddWithValue("$source", source);
            insert.Parameters.AddWithValue("$payload", payload);
            insert.Parameters.AddWithValue("$prev", _lastHash);
            insert.Parameters.AddWithValue("$hash", hash);
            var id = (long)insert.ExecuteScalar()!;

            var evt = new EvidenceEvent(id, ticks, kind, source, payload, _lastHash, hash);
            _lastHash = hash;
            return evt;
        }
    }

    /// <summary>
    /// Belirli türdeki kayıtların kaynak ve içeriğini eskiden yeniye okur (yalnızca okuma).
    /// Ör. servis açılışında daha önce doğrulanmış imzaları yeniden yüklemek için.
    /// </summary>
    public List<(string Source, string Payload)> ReadByKind(string kind)
    {
        lock (_writeLock)
        {
            using var read = _connection.CreateCommand();
            read.CommandText = "SELECT source, payload FROM evidence WHERE kind = $kind ORDER BY id";
            read.Parameters.AddWithValue("$kind", kind);
            using var reader = read.ExecuteReader();
            var list = new List<(string, string)>();
            while (reader.Read()) list.Add((reader.GetString(0), reader.GetString(1)));
            return list;
        }
    }

    /// <summary>
    /// Tüm zinciri baştan sona doğrular.
    /// </summary>
    /// <returns>Bozulma yoksa null; varsa ilk bozuk kaydın id'si.</returns>
    public long? Verify()
    {
        using var read = _connection.CreateCommand();
        read.CommandText = "SELECT id, ts_ticks, kind, source, payload, prev_hash, hash FROM evidence ORDER BY id";
        using var reader = read.ExecuteReader();

        var expectedPrev = GenesisHash;
        long expectedId = 1;
        while (reader.Read())
        {
            var id = reader.GetInt64(0);
            var prev = reader.GetString(5);
            var hash = reader.GetString(6);
            var recomputed = ComputeHash(prev, reader.GetInt64(1), reader.GetString(2), reader.GetString(3), reader.GetString(4));

            // Sıra atlaması = silinmiş kayıt; prev uyuşmazlığı = araya ekleme/silme; hash uyuşmazlığı = değiştirme.
            if (id != expectedId || prev != expectedPrev || hash != recomputed) return id;

            expectedPrev = hash;
            expectedId++;
        }
        return null;
    }

    /// <summary>
    /// Kayıt hash'i: SHA-256(prev | ticks | kind | source | payload).
    /// Alanlar uzunluk önekiyle birleştirilir, böylece sınır kaydırma ile çakışma üretilemez.
    /// </summary>
    private static string ComputeHash(string prevHash, long ticks, string kind, string source, string payload)
    {
        var sb = new StringBuilder();
        foreach (var part in new[] { prevHash, ticks.ToString(), kind, source, payload })
            sb.Append(part.Length).Append(':').Append(part).Append('|');
        return Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString())));
    }

    /// <inheritdoc />
    public void Dispose() => _connection.Dispose();
}
