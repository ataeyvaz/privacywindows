using System.Text.Json;

namespace PrivacyWindows.Core.Network;

/// <summary>
/// Ağ ve DNS özetlerini kanıt defteri kayıtlarına çevirir.
/// </summary>
public static class NetworkRecords
{
    /// <summary>Bir programın bir uzak adresle penceredeki trafiği.</summary>
    public const string KindFlow = "net.flow";
    /// <summary>Bir programın bir alan adı için penceredeki DNS sorguları.</summary>
    public const string KindDns = "dns.query";

    /// <summary>
    /// Akış özetlerini defter kayıtlarına çevirir; alan adını DNS eşlemesinden ekler.
    /// </summary>
    /// <param name="flows">Penceredeki akışlar.</param>
    /// <param name="dns">IP → alan adı eşlemesi için DNS toplayıcısı.</param>
    public static List<(string Kind, string Source, string Payload)> Flows(
        Dictionary<FlowKey, FlowStats> flows, DnsAggregator dns)
    {
        var list = new List<(string, string, string)>(flows.Count);
        foreach (var (k, s) in flows.OrderBy(f => f.Value.FirstUtc))
        {
            var domain = dns.NameFor(k.Image, k.Remote, out var sameApp);
            list.Add((KindFlow, k.Image, JsonSerializer.Serialize(new
            {
                remote = k.Remote,
                port = k.Port,
                transport = k.Transport.ToString().ToLowerInvariant(),
                domain,
                domainFromSameApp = domain is null ? (bool?)null : sameApp,
                bytesOut = s.BytesOut,
                bytesIn = s.BytesIn,
                sends = s.SendsOut,
                receives = s.ReceivesIn,
                connects = s.Connects,
                pids = s.Pids.Order().ToArray(),
                firstUtc = s.FirstUtc,
                lastUtc = s.LastUtc
            })));
        }
        return list;
    }

    /// <summary>DNS sorgu özetlerini defter kayıtlarına çevirir.</summary>
    public static List<(string Kind, string Source, string Payload)> Dns(
        Dictionary<(string Image, string Name, int Type), DnsStats> queries)
    {
        var list = new List<(string, string, string)>(queries.Count);
        foreach (var (k, s) in queries.OrderBy(q => q.Value.FirstUtc))
        {
            list.Add((KindDns, k.Image, JsonSerializer.Serialize(new
            {
                name = k.Name,
                type = TypeName(k.Type),
                count = s.Count,
                addresses = s.Addresses.ToArray(),
                firstUtc = s.FirstUtc,
                lastUtc = s.LastUtc
            })));
        }
        return list;
    }

    /// <summary>DNS kayıt türü numarasını okunur ada çevirir (bilinmiyorsa sayının kendisi).</summary>
    public static string TypeName(int type) => type switch
    {
        1 => "A",
        5 => "CNAME",
        12 => "PTR",
        15 => "MX",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        64 => "SVCB",
        65 => "HTTPS",
        255 => "ANY",
        _ => type.ToString(System.Globalization.CultureInfo.InvariantCulture)
    };
}
