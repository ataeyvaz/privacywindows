using System.Net;
using System.Text.Json;
using PrivacyWindows.Core.Network;
using PrivacyWindows.Core.Processes;

namespace PrivacyWindows.Tests;

public sealed class NetworkTests
{
    private static readonly DateTime T0 = new(2026, 12, 7, 10, 0, 0, DateTimeKind.Utc);
    private const string Chrome = @"C:\Program Files\Google\Chrome\Application\chrome.exe";

    [Fact]
    public void Akis_bayt_ve_baglanti_sayaclari_toplanir()
    {
        var f = new FlowAggregator();
        var ip = IPAddress.Parse("142.250.187.142");
        f.Add(Chrome, 100, ip, 443, Transport.Tcp, 0, 0, connect: true, T0);
        f.Add(Chrome, 100, ip, 443, Transport.Tcp, 500, 0, false, T0.AddSeconds(1));
        f.Add(Chrome, 101, ip, 443, Transport.Tcp, 0, 1500, false, T0.AddSeconds(2));

        var flows = f.Drain(out _);
        var s = Assert.Single(flows).Value;
        Assert.Equal(500, s.BytesOut);
        Assert.Equal(1500, s.BytesIn);
        Assert.Equal(1, s.Connects);
        Assert.Equal([100, 101], s.Pids.Order());
        Assert.Equal(T0, s.FirstUtc);
        Assert.Equal(T0.AddSeconds(2), s.LastUtc);
        Assert.Empty(f.Drain(out _)); // pencere sıfırlandı
    }

    [Fact]
    public void Loopback_akis_olmaz_yalnizca_sayilir_ve_eslenmis_ipv6_duzlenir()
    {
        var f = new FlowAggregator();
        f.Add("a.exe", 1, IPAddress.Loopback, 80, Transport.Tcp, 100, 0, false, T0);
        f.Add("a.exe", 1, IPAddress.IPv6Loopback, 80, Transport.Tcp, 0, 50, false, T0);
        f.Add("a.exe", 1, IPAddress.Parse("::ffff:1.2.3.4"), 443, Transport.Tcp, 10, 0, false, T0);

        var flows = f.Drain(out var loop);
        Assert.Equal(150, loop);
        Assert.Equal("1.2.3.4", Assert.Single(flows).Key.Remote);
    }

    [Fact]
    public void Akis_siniri_dolunca_IsFull_olur()
    {
        var f = new FlowAggregator(maxFlows: 2);
        f.Add("a", 1, IPAddress.Parse("1.1.1.1"), 1, Transport.Udp, 1, 0, false, T0);
        Assert.False(f.IsFull);
        f.Add("a", 1, IPAddress.Parse("1.1.1.2"), 1, Transport.Udp, 1, 0, false, T0);
        Assert.True(f.IsFull);
    }

    [Fact]
    public void Dns_sonuclari_ayiklanir()
    {
        Assert.Equal(["142.250.187.142"], DnsAggregator.ParseAddresses("::ffff:142.250.187.142;142.250.187.142;"));
        Assert.Equal(["1.2.3.4", "2a00:1450:4017:80b::200e"],
            DnsAggregator.ParseAddresses("type:  5 cdn.example.net;1.2.3.4;2a00:1450:4017:80b::200e;1234"));
        Assert.Empty(DnsAggregator.ParseAddresses(null));
    }

    [Fact]
    public void Dns_cift_olay_bir_kez_sayilir_ve_ip_alan_adina_eslenir()
    {
        var d = new DnsAggregator();
        d.Add(Chrome, "WWW.Google.com.", 1, "142.250.187.142;", T0);
        d.Add(Chrome, "www.google.com", 1, "142.250.187.142;", T0.AddMilliseconds(5)); // aynı sorgu, ikinci olay
        d.Add(Chrome, "www.google.com", 1, "142.250.187.142;", T0.AddSeconds(30));      // gerçek tekrar

        Assert.Equal("www.google.com", d.NameFor(Chrome, "142.250.187.142", out var same));
        Assert.True(same);
        Assert.Equal("www.google.com", d.NameFor("baska.exe", "142.250.187.142", out var same2));
        Assert.False(same2);

        var q = Assert.Single(d.Drain());
        Assert.Equal(2, q.Value.Count);
        Assert.Empty(d.Drain());
        Assert.NotNull(d.NameFor(Chrome, "142.250.187.142", out _)); // eşleme pencereler arası korunur
    }

    [Fact]
    public void Akis_kaydi_alan_adini_icerir()
    {
        var d = new DnsAggregator();
        d.Add(Chrome, "graph.facebook.com", 1, "157.240.1.1;", T0);
        var f = new FlowAggregator();
        f.Add(Chrome, 7, IPAddress.Parse("157.240.1.1"), 443, Transport.Tcp, 2048, 0, false, T0);

        var rec = Assert.Single(NetworkRecords.Flows(f.Drain(out _), d));
        Assert.Equal(NetworkRecords.KindFlow, rec.Kind);
        Assert.Equal(Chrome, rec.Source);
        var p = JsonDocument.Parse(rec.Payload).RootElement;
        Assert.Equal("graph.facebook.com", p.GetProperty("domain").GetString());
        Assert.Equal(2048, p.GetProperty("bytesOut").GetInt64());
        Assert.Equal("tcp", p.GetProperty("transport").GetString());

        var dnsRec = Assert.Single(NetworkRecords.Dns(d.Drain()));
        Assert.Equal("A", JsonDocument.Parse(dnsRec.Payload).RootElement.GetProperty("type").GetString());
    }

    [Fact]
    public void Surec_tablosu_bitenleri_kisa_sure_hatirlar()
    {
        var t = new ProcessTable();
        t.Add(new ProcessInfo(42, @"C:\x.exe", 1, T0, null));
        Assert.Equal(@"C:\x.exe", t.ImageOf(42));
        Assert.NotNull(t.Remove(42));
        Assert.Equal(0, t.Count);
        Assert.Equal(@"C:\x.exe", t.ImageOf(42)); // geç gelen ağ olayı için
        Assert.Equal("pid:99", t.ImageOf(99));
        Assert.Equal("System", t.ImageOf(4));
    }
}
