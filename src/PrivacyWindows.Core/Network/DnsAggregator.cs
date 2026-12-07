using System.Net;

namespace PrivacyWindows.Core.Network;

/// <summary>Bir programın bir alan adı için penceredeki sorgu özeti.</summary>
public sealed class DnsStats
{
    /// <summary>Sorgu sayısı.</summary>
    public int Count { get; set; }
    /// <summary>Dönen IP adresleri (en fazla birkaç tane).</summary>
    public SortedSet<string> Addresses { get; } = new(StringComparer.Ordinal);
    /// <summary>İlk sorgu zamanı.</summary>
    public DateTime FirstUtc { get; set; }
    /// <summary>Son sorgu zamanı.</summary>
    public DateTime LastUtc { get; set; }
}

/// <summary>
/// DNS sorgularını program + alan adı bazında toplar ve hangi IP'nin hangi alan adına ait olduğunu
/// hatırlar. Böylece ağ akışları "142.250.x.x" yerine "www.google.com" olarak raporlanabilir
/// (Android'deki VPN DNS eşlemesinin karşılığı). İş parçacığı güvenlidir.
/// </summary>
/// <param name="maxEntries">Penceredeki en fazla sorgu anahtarı.</param>
/// <param name="maxIpMap">IP → alan adı eşlemesinin en fazla boyutu (dolunca sıfırlanır).</param>
public sealed class DnsAggregator(int maxEntries = 10_000, int maxIpMap = 16_384)
{
    private const int MaxAddressesPerName = 8;
    private static readonly TimeSpan DuplicateWindow = TimeSpan.FromSeconds(1);

    private Dictionary<(string Image, string Name, int Type), DnsStats> _queries = [];
    private readonly Dictionary<(string Image, string Ip), string> _ipToName = [];
    private readonly Lock _lock = new();

    /// <summary>Bellek sınırına ulaşıldı mı (erken boşaltma gerekir).</summary>
    public bool IsFull { get { lock (_lock) return _queries.Count >= maxEntries; } }

    /// <summary>
    /// Tamamlanmış bir DNS sorgusunu ekler.
    /// Aynı sorgu Windows'ta iki olayla (istemci ve önbellek servisi) bildirilebildiği için
    /// aynı program + ad + tür 1 saniye içinde tekrar gelirse sayılmaz, yalnızca sonuçları eklenir.
    /// </summary>
    /// <param name="image">Sorguyu yapan programın exe yolu.</param>
    /// <param name="name">Sorgulanan alan adı.</param>
    /// <param name="type">Kayıt türü (1=A, 28=AAAA, 5=CNAME, 65=HTTPS…).</param>
    /// <param name="results">Windows'un QueryResults metni (";" ile ayrılmış).</param>
    /// <param name="timeUtc">Olay zamanı.</param>
    public void Add(string image, string name, int type, string? results, DateTime timeUtc)
    {
        if (string.IsNullOrWhiteSpace(name)) return;
        name = name.Trim().TrimEnd('.').ToLowerInvariant();
        var ips = ParseAddresses(results);

        lock (_lock)
        {
            var key = (image, name, type);
            if (!_queries.TryGetValue(key, out var s))
            {
                s = new DnsStats { FirstUtc = timeUtc, Count = 1 };
                _queries[key] = s;
            }
            else if (timeUtc - s.LastUtc > DuplicateWindow)
            {
                s.Count++;
            }
            s.LastUtc = timeUtc;

            if (_ipToName.Count + ips.Count > maxIpMap) { _ipToName.Clear(); _ipToAnyName.Clear(); }
            foreach (var ip in ips)
            {
                if (s.Addresses.Count < MaxAddressesPerName) s.Addresses.Add(ip);
                _ipToName[(image, ip)] = name;
                _ipToAnyName[ip] = name;
            }
        }
    }

    private readonly Dictionary<string, string> _ipToAnyName = [];

    /// <summary>
    /// Bir programın bağlandığı IP'nin alan adını döndürür.
    /// Önce aynı programın sorgusuna bakar; yoksa başka bir programın aynı IP için yaptığı sorguya
    /// (<paramref name="sameApp"/> = false; CDN IP'leri birden çok alan adına ait olabileceği için daha az kesin).
    /// </summary>
    public string? NameFor(string image, string ip, out bool sameApp)
    {
        lock (_lock)
        {
            if (_ipToName.TryGetValue((image, ip), out var n)) { sameApp = true; return n; }
            sameApp = false;
            return _ipToAnyName.GetValueOrDefault(ip);
        }
    }

    /// <summary>Biriken sorguları döndürür ve yeni pencere başlatır. IP eşlemesi korunur.</summary>
    public Dictionary<(string Image, string Name, int Type), DnsStats> Drain()
    {
        lock (_lock)
        {
            var result = _queries;
            _queries = [];
            return result;
        }
    }

    /// <summary>
    /// Windows QueryResults metnindeki IP adreslerini ayıklar.
    /// Örnek: "::ffff:142.250.187.142;142.250.187.142;" ya da "type:  5 cdn.example.net;1.2.3.4;".
    /// IP olmayan parçalar (CNAME vb.) atlanır.
    /// </summary>
    public static List<string> ParseAddresses(string? results)
    {
        var list = new List<string>();
        if (string.IsNullOrEmpty(results)) return list;
        foreach (var raw in results.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            // "1234" gibi düz sayılar da IPv4 sayılır; yalnızca nokta/iki nokta içerenleri al.
            if (!raw.Contains('.') && !raw.Contains(':')) continue;
            if (!IPAddress.TryParse(raw, out var ip)) continue;
            var text = FlowAggregator.Normalize(ip).ToString();
            if (!list.Contains(text)) list.Add(text);
        }
        return list;
    }
}
