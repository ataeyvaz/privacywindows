using System.Text.Json;
using System.Text.RegularExpressions;
using PrivacyWindows.Core.Analysis;

namespace PrivacyWindows.Core.Network;

/// <summary>Temizlenmiş istek adresi: gizli olabilecek kısımlar atılmış, deftere yazılabilir biçim.</summary>
/// <param name="Scheme">"http", "https" ya da "?" (bilinmiyor).</param>
/// <param name="Host">Küçük harfli sunucu adı ya da IP.</param>
/// <param name="Path">Yol (gizli görünen parçalar "{…}" ile değiştirilmiş, en çok 200 karakter).</param>
/// <param name="QueryKeys">Sorgu parametrelerinin YALNIZCA adları (değerleri atılır).</param>
public sealed record UrlRecord(string Scheme, string Host, string Path, string[] QueryKeys);

/// <summary>
/// Ham istek adresini deftere yazmadan önce temizler. Amaç "nereye istek gitti" bilgisini tutmak, parola/anahtar
/// sızdırmamak: kullanıcı adı:parola kısmı, sorgu DEĞERLERİ, #parça ve uzun rastgele görünen yol parçaları atılır.
/// İçerik (gövde) hiçbir zaman toplanmaz.
/// </summary>
public static partial class UrlSanitizer
{
    private const int MaxPath = 200, MaxKeys = 10, MaxKeyLen = 30;

    // 20+ karakterlik harf/rakam/-/_ dizisi (rakam içeren) ya da 32+ hex: token, oturum kimliği, GUID benzeri.
    [GeneratedRegex(@"^(?=.*\d)[A-Za-z0-9_\-=%]{20,}$|^[0-9a-fA-F]{32,}$")]
    private static partial Regex SecretLike();

    /// <summary>
    /// Adresi temizler.
    /// </summary>
    /// <param name="raw">"http://host/yol?x=1" ya da şemasız "host/yol?x=1".</param>
    /// <returns>Temiz kayıt; boş/yerel (localhost, özel ağ) adreslerde null.</returns>
    public static UrlRecord? Sanitize(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var s = raw.Trim();
        var scheme = "?";
        var sep = s.IndexOf("://", StringComparison.Ordinal);
        if (sep > 0 && sep <= 10)
        {
            scheme = s[..sep].ToLowerInvariant();
            s = s[(sep + 3)..];
        }
        var hash = s.IndexOf('#');
        if (hash >= 0) s = s[..hash];

        string query = "";
        var q = s.IndexOf('?');
        if (q >= 0) { query = s[(q + 1)..]; s = s[..q]; }

        var slash = s.IndexOf('/');
        var authority = slash >= 0 ? s[..slash] : s;
        var path = slash >= 0 ? s[slash..] : "/";

        var at = authority.LastIndexOf('@'); // kullanıcı:parola@ kısmını at
        if (at >= 0) authority = authority[(at + 1)..];
        var host = authority;
        if (authority.StartsWith('[')) { var end = authority.IndexOf(']'); host = end > 0 ? authority[1..end] : authority; }
        else { var colon = authority.LastIndexOf(':'); if (colon > 0) host = authority[..colon]; }
        host = host.Trim().TrimEnd('.').ToLowerInvariant();
        if (host.Length == 0 || host.Length > 253) return null;
        if (host is "localhost" || ActivityAnalyzer.IsLocalAddress(host)) return null;

        var segments = path.Split('/', StringSplitOptions.None)
            .Select(seg => seg.Length >= 20 && SecretLike().IsMatch(seg) ? "{…}" : seg);
        path = string.Join('/', segments);
        if (path.Length > MaxPath) path = path[..MaxPath] + "…";

        var keys = query.Split('&', StringSplitOptions.RemoveEmptyEntries)
            .Select(kv => { var e = kv.IndexOf('='); var k = e >= 0 ? kv[..e] : kv; return k.Length > MaxKeyLen ? k[..MaxKeyLen] + "…" : k; })
            .Where(k => k.Length > 0).Distinct(StringComparer.Ordinal).Take(MaxKeys).ToArray();
        return new UrlRecord(scheme, host, path, keys);
    }
}

/// <summary>Bir programın bir adrese penceredeki istek özeti.</summary>
public sealed class UrlStats
{
    /// <summary>İstek sayısı.</summary>
    public int Count;
    /// <summary>İlk istek.</summary>
    public DateTime FirstUtc;
    /// <summary>Son istek.</summary>
    public DateTime LastUtc;
    /// <summary>Görülen sorgu parametre adları (en çok 10).</summary>
    public HashSet<string> QueryKeys = [];
    /// <summary>İsteği yapan süreç kimlikleri.</summary>
    public HashSet<int> Pids = [];
}

/// <summary>
/// URL isteklerini bellekte (program + şema + sunucu + yol) bazında toplar; ağ/DNS özetleriyle aynı pencerede
/// deftere "net.url" olarak yazılır. Üst sınır aşılırsa yeni adresler sayılıp atılır (bellek sınırı).
/// İş parçacığı güvenlidir.
/// </summary>
public sealed class UrlAggregator
{
    /// <summary>Kayıt türü.</summary>
    public const string KindUrl = "net.url";
    private const int MaxEntries = 5000, FullAt = 3000;

    private readonly Dictionary<(string Image, string Scheme, string Host, string Path, string Via), UrlStats> _map = [];
    private readonly Lock _lock = new();
    private long _dropped;

    /// <summary>Üst sınıra yaklaşıldı mı (erken yazım için)?</summary>
    public bool IsFull { get { lock (_lock) return _map.Count >= FullAt; } }

    /// <summary>Sınır yüzünden atılan yeni adres sayısı (Drain ile sıfırlanır).</summary>
    public long Dropped { get { lock (_lock) return _dropped; } }

    /// <summary>Bir isteği ekler.</summary>
    /// <param name="image">Programın exe yolu.</param>
    /// <param name="pid">Süreç kimliği.</param>
    /// <param name="via">"wininet" ya da "winhttp".</param>
    /// <param name="url">Temizlenmiş adres.</param>
    /// <param name="timeUtc">İstek zamanı.</param>
    public void Add(string image, int pid, string via, UrlRecord url, DateTime timeUtc)
    {
        lock (_lock)
        {
            var key = (image, url.Scheme, url.Host, url.Path, via);
            if (!_map.TryGetValue(key, out var st))
            {
                if (_map.Count >= MaxEntries) { _dropped++; return; }
                _map[key] = st = new UrlStats { FirstUtc = timeUtc };
            }
            st.Count++;
            st.LastUtc = timeUtc;
            st.Pids.Add(pid);
            foreach (var k in url.QueryKeys) if (st.QueryKeys.Count < 10) st.QueryKeys.Add(k);
        }
    }

    /// <summary>Biriken özetleri deftere yazılacak kayıtlara çevirir ve sıfırlar.</summary>
    public List<(string Kind, string Source, string Payload)> Drain(out long dropped)
    {
        List<KeyValuePair<(string Image, string Scheme, string Host, string Path, string Via), UrlStats>> items;
        lock (_lock)
        {
            items = [.. _map];
            _map.Clear();
            dropped = _dropped;
            _dropped = 0;
        }
        return [.. items.OrderBy(i => i.Value.FirstUtc).Select(i => (KindUrl, i.Key.Image, JsonSerializer.Serialize(new
        {
            scheme = i.Key.Scheme, host = i.Key.Host, path = i.Key.Path, queryKeys = i.Value.QueryKeys.Order().ToArray(),
            count = i.Value.Count, via = i.Key.Via, pids = i.Value.Pids.Order().ToArray(),
            firstUtc = i.Value.FirstUtc, lastUtc = i.Value.LastUtc
        })))];
    }
}
