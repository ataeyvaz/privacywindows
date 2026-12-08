using System.Net;
using System.Net.Sockets;

namespace PrivacyWindows.Core.Network;

/// <summary>
/// Yerel IP → ülke eşleştirmesi. Veritabanı bu programla gelmez ve internetten indirilmez (ağ isteği yok);
/// kullanıcı isterse "başlangıç_ip,bitiş_ip,ÜLKE_KODU" biçiminde bir CSV dosyası koyar
/// (ör. db-ip.com "IP to Country Lite" CSV'si). Yalnızca IPv4 satırları okunur; IPv6 satırları yok sayılır.
/// Dosya yoksa <see cref="IsLoaded"/> false olur ve ülke özellikleri sessizce kapalı kalır.
/// </summary>
public sealed class GeoIpDatabase
{
    private uint[] _starts = [];
    private uint[] _ends = [];
    private string[] _codes = [];

    /// <summary>Veritabanında kayıt var mı.</summary>
    public bool IsLoaded => _starts.Length > 0;
    /// <summary>Yüklenen aralık sayısı.</summary>
    public int Count => _starts.Length;

    /// <summary>
    /// Aranan standart yerler: ProgramData\PrivacyWindows\geoip.csv ve %LOCALAPPDATA%\PrivacyWindows\geoip.csv.
    /// </summary>
    public static IEnumerable<string> DefaultPaths()
    {
        yield return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PrivacyWindows", "geoip.csv");
        yield return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PrivacyWindows", "geoip.csv");
    }

    /// <summary>Standart yerlerden ilk bulunan dosyayı yükler; yoksa boş veritabanı döner.</summary>
    public static GeoIpDatabase LoadDefault()
    {
        foreach (var p in DefaultPaths())
            if (File.Exists(p)) return Load(File.ReadLines(p));
        return new GeoIpDatabase();
    }

    /// <summary>CSV satırlarından yükler; bozuk satırlar atlanır.</summary>
    public static GeoIpDatabase Load(IEnumerable<string> lines)
    {
        var rows = new List<(uint S, uint E, string C)>();
        foreach (var line in lines)
        {
            var parts = line.Split(',');
            if (parts.Length < 3) continue;
            if (!TryV4(parts[0].Trim('"', ' '), out var s) || !TryV4(parts[1].Trim('"', ' '), out var e)) continue;
            var cc = parts[2].Trim('"', ' ').ToUpperInvariant();
            if (cc.Length != 2 || e < s) continue;
            rows.Add((s, e, cc));
        }
        rows.Sort((a, b) => a.S.CompareTo(b.S));
        return new GeoIpDatabase
        {
            _starts = rows.Select(r => r.S).ToArray(),
            _ends = rows.Select(r => r.E).ToArray(),
            _codes = rows.Select(r => r.C).ToArray()
        };
    }

    /// <summary>IP adresinin ülke kodunu verir (ör. "CN"); bulunamazsa ya da IPv6/geçersizse null.</summary>
    public string? Lookup(string ip)
    {
        if (!IsLoaded || !TryV4(ip, out var v)) return null;
        var i = Array.BinarySearch(_starts, v);
        if (i < 0) i = ~i - 1;
        return i >= 0 && v <= _ends[i] ? _codes[i] : null;
    }

    private static bool TryV4(string s, out uint value)
    {
        value = 0;
        if (!IPAddress.TryParse(s, out var ip) || ip.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = ip.GetAddressBytes();
        value = (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
        return true;
    }

    private static readonly Dictionary<string, string> Countries = new()
    {
        ["TR"] = "Türkiye", ["US"] = "ABD", ["CN"] = "Çin", ["RU"] = "Rusya", ["DE"] = "Almanya", ["GB"] = "Birleşik Krallık",
        ["FR"] = "Fransa", ["NL"] = "Hollanda", ["IE"] = "İrlanda", ["IN"] = "Hindistan", ["JP"] = "Japonya", ["KR"] = "Güney Kore",
        ["KP"] = "Kuzey Kore", ["IR"] = "İran", ["SG"] = "Singapur", ["HK"] = "Hong Kong", ["CA"] = "Kanada", ["BR"] = "Brezilya",
        ["UA"] = "Ukrayna", ["IL"] = "İsrail", ["AE"] = "BAE", ["SE"] = "İsveç", ["CH"] = "İsviçre", ["IT"] = "İtalya", ["ES"] = "İspanya",
        ["AU"] = "Avustralya", ["PL"] = "Polonya", ["FI"] = "Finlandiya", ["BG"] = "Bulgaristan", ["RO"] = "Romanya", ["LT"] = "Litvanya"
    };

    /// <summary>Ülke kodunun Türkçe adı; bilinmiyorsa kodun kendisi.</summary>
    public static string CountryName(string code) => Countries.TryGetValue(code, out var n) ? n : code;
}
