using System.Net;

namespace PrivacyWindows.Core.Network;

/// <summary>Taşıma protokolü.</summary>
public enum Transport
{
    /// <summary>TCP.</summary>
    Tcp,
    /// <summary>UDP.</summary>
    Udp
}

/// <summary>
/// Bir akışın kimliği: hangi program, hangi uzak adres/port, hangi protokol.
/// </summary>
/// <param name="Image">Programın exe yolu.</param>
/// <param name="Remote">Uzak IP adresi (metin).</param>
/// <param name="Port">Uzak port.</param>
/// <param name="Transport">TCP ya da UDP.</param>
public readonly record struct FlowKey(string Image, string Remote, int Port, Transport Transport);

/// <summary>
/// Bir zaman penceresinde bir akış için biriken sayaçlar.
/// </summary>
public sealed class FlowStats
{
    /// <summary>Gönderilen bayt.</summary>
    public long BytesOut { get; set; }
    /// <summary>Alınan bayt.</summary>
    public long BytesIn { get; set; }
    /// <summary>Gönderim olayı sayısı.</summary>
    public int SendsOut { get; set; }
    /// <summary>Alım olayı sayısı.</summary>
    public int ReceivesIn { get; set; }
    /// <summary>TCP bağlantı denemesi sayısı.</summary>
    public int Connects { get; set; }
    /// <summary>Penceredeki ilk olay.</summary>
    public DateTime FirstUtc { get; set; }
    /// <summary>Penceredeki son olay.</summary>
    public DateTime LastUtc { get; set; }
    /// <summary>Bu akışı yapan PID'ler (en fazla birkaç tane tutulur).</summary>
    public HashSet<int> Pids { get; } = [];
}

/// <summary>
/// Paket başına gelen çekirdek ağ olaylarını bellekte toplar; deftere paket paket değil,
/// pencere başına (ör. 5 dk) akış özeti yazılır. Böylece defter ve disk şişmez.
/// Yerel döngü (127.0.0.1, ::1) trafiği bilgisayardan çıkmadığı için yalnızca sayılır.
/// İş parçacığı güvenlidir.
/// </summary>
/// <param name="maxFlows">Bellekteki en fazla akış; aşılınca <see cref="IsFull"/> true olur ve erken boşaltılmalıdır.</param>
public sealed class FlowAggregator(int maxFlows = 20_000)
{
    private const int MaxPidsPerFlow = 8;

    private Dictionary<FlowKey, FlowStats> _flows = [];
    private readonly Lock _lock = new();
    private long _loopbackBytes;

    /// <summary>Bellek sınırına ulaşıldı mı (erken boşaltma gerekir).</summary>
    public bool IsFull { get { lock (_lock) return _flows.Count >= maxFlows; } }

    /// <summary>
    /// Bir gönderim/alım/bağlantı olayını ekler.
    /// </summary>
    /// <param name="image">Programın exe yolu.</param>
    /// <param name="pid">Süreç kimliği.</param>
    /// <param name="remote">Uzak adres.</param>
    /// <param name="port">Uzak port.</param>
    /// <param name="transport">Protokol.</param>
    /// <param name="bytesOut">Gönderilen bayt (yoksa 0).</param>
    /// <param name="bytesIn">Alınan bayt (yoksa 0).</param>
    /// <param name="connect">TCP bağlantı denemesi mi.</param>
    /// <param name="timeUtc">Olay zamanı.</param>
    public void Add(string image, int pid, IPAddress remote, int port, Transport transport,
        long bytesOut, long bytesIn, bool connect, DateTime timeUtc)
    {
        if (IPAddress.IsLoopback(remote))
        {
            Interlocked.Add(ref _loopbackBytes, bytesOut + bytesIn);
            return;
        }

        var key = new FlowKey(image, Normalize(remote).ToString(), port, transport);
        lock (_lock)
        {
            if (!_flows.TryGetValue(key, out var s))
            {
                s = new FlowStats { FirstUtc = timeUtc };
                _flows[key] = s;
            }
            s.BytesOut += bytesOut;
            s.BytesIn += bytesIn;
            if (bytesOut > 0) s.SendsOut++;
            if (bytesIn > 0) s.ReceivesIn++;
            if (connect) s.Connects++;
            s.LastUtc = timeUtc;
            if (s.Pids.Count < MaxPidsPerFlow) s.Pids.Add(pid);
        }
    }

    /// <summary>
    /// Biriken akışları döndürür ve sayaçları sıfırlar (yeni pencere başlar).
    /// </summary>
    /// <param name="loopbackBytes">Pencerede sayılan yerel döngü baytı.</param>
    public Dictionary<FlowKey, FlowStats> Drain(out long loopbackBytes)
    {
        loopbackBytes = Interlocked.Exchange(ref _loopbackBytes, 0);
        lock (_lock)
        {
            var result = _flows;
            _flows = [];
            return result;
        }
    }

    /// <summary>IPv4'e eşlenmiş IPv6 adreslerini (::ffff:1.2.3.4) düz IPv4'e çevirir.</summary>
    public static IPAddress Normalize(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;
}
