using System.Net;
using System.Net.Sockets;

namespace PrivacyWindows.Core.Network;

/// <summary>
/// Yerel IP → ülke eşleştirmesi. Veritabanı programa GÖMÜLÜDÜR (DB-IP "IP to Country Lite", CC BY 4.0, db-ip.com; Aralık 2026 sürümü,
/// yalnızca IPv4) ve kendiliğinden hiç güncellenmez; yalnızca kullanıcı Ayarlar'daki düğmeyle isterse <see cref="GeoIpUpdater"/> indirir. Kullanıcı "başlangıç_ip,bitiş_ip,ÜLKE_KODU" biçiminde
/// kendi geoip.csv dosyasını koyarsa o öncelik alır. IPv6 satırları yok sayılır. Ülke bilgisi yaklaşıktır: CDN/anycast adresleri,
/// VPN ve proxy gerçek konumu gizleyebilir; veri zamanla eskir.
/// </summary>
public sealed class GeoIpDatabase
{
    private uint[] _starts = [];
    private uint[] _ends = [];
    private string[] _codes = [];

    /// <summary>Verinin kaynağı: "kullanıcı dosyası", "gömülü" ya da boş.</summary>
    public string Source { get; private set; } = "";
    /// <summary>Gömülü veritabanının atıf metni (CC BY 4.0 gereği Hakkında'da gösterilir).</summary>
    public const string Attribution = "IP to Country Lite veritabanı DB-IP.com tarafından sağlanır (CC BY 4.0, https://db-ip.com).";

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

    /// <summary>Önce kullanıcının geoip.csv dosyasını, yoksa gömülü veritabanını yükler.</summary>
    public static GeoIpDatabase LoadDefault()
    {
        foreach (var p in DefaultPaths())
            if (File.Exists(p)) { var u = Load(File.ReadLines(p)); u.Source = "kullanıcı dosyası"; return u; }
        try
        {
            using var res = typeof(GeoIpDatabase).Assembly.GetManifestResourceStream("geoip-v4.csv.gz");
            if (res is null) return new GeoIpDatabase();
            using var gz = new System.IO.Compression.GZipStream(res, System.IO.Compression.CompressionMode.Decompress);
            using var rd = new StreamReader(gz);
            var db = Load(ReadAll(rd));
            db.Source = "gömülü";
            return db;
        }
        catch (Exception) { return new GeoIpDatabase(); }
    }

    private static IEnumerable<string> ReadAll(StreamReader r)
    {
        while (r.ReadLine() is { } line) yield return line;
    }

    /// <summary>CSV satırlarından yükler; bozuk satırlar atlanır.</summary>
    public static GeoIpDatabase Load(IEnumerable<string> lines)
    {
        var rows = new List<(uint S, uint E, string C)>();
        var codes = new Dictionary<string, string>(StringComparer.Ordinal); // aynı ülke kodu tek nesne (bellek)
        foreach (var line in lines)
        {
            var parts = line.Split(',');
            if (parts.Length < 3) continue;
            if (!TryV4(parts[0].Trim('"', ' '), out var s) || !TryV4(parts[1].Trim('"', ' '), out var e)) continue;
            var cc = parts[2].Trim('"', ' ').ToUpperInvariant();
            if (cc.Length != 2 || e < s) continue;
            rows.Add((s, e, codes.TryGetValue(cc, out var shared) ? shared : codes[cc] = cc));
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
        ["KZ"] = "Kazakistan", ["ZA"] = "Güney Afrika", ["LU"] = "Lüksemburg", ["AT"] = "Avusturya", ["BE"] = "Belçika", ["CZ"] = "Çekya",
        ["HU"] = "Macaristan", ["GR"] = "Yunanistan", ["PT"] = "Portekiz", ["NO"] = "Norveç", ["DK"] = "Danimarka", ["MX"] = "Meksika",
        ["AR"] = "Arjantin", ["CL"] = "Şili", ["CO"] = "Kolombiya", ["ID"] = "Endonezya", ["TH"] = "Tayland", ["VN"] = "Vietnam",
        ["MY"] = "Malezya", ["PH"] = "Filipinler", ["PK"] = "Pakistan", ["SA"] = "Suudi Arabistan", ["EG"] = "Mısır", ["NG"] = "Nijerya",
        ["BY"] = "Belarus", ["MD"] = "Moldova", ["LV"] = "Letonya", ["EE"] = "Estonya", ["SK"] = "Slovakya", ["SI"] = "Slovenya",
        ["HR"] = "Hırvatistan", ["RS"] = "Sırbistan", ["TW"] = "Tayvan", ["NZ"] = "Yeni Zelanda", ["AZ"] = "Azerbaycan", ["GE"] = "Gürcistan",
        ["AM"] = "Ermenistan", ["UZ"] = "Özbekistan", ["IQ"] = "Irak", ["SY"] = "Suriye", ["QA"] = "Katar", ["KW"] = "Kuveyt",
        ["CY"] = "Kıbrıs", ["IS"] = "İzlanda", ["MT"] = "Malta", ["MA"] = "Fas", ["TN"] = "Tunus", ["DZ"] = "Cezayir",
        ["TR"] = "Türkiye", ["US"] = "ABD", ["CN"] = "Çin", ["RU"] = "Rusya", ["DE"] = "Almanya", ["GB"] = "Birleşik Krallık",
        ["FR"] = "Fransa", ["NL"] = "Hollanda", ["IE"] = "İrlanda", ["IN"] = "Hindistan", ["JP"] = "Japonya", ["KR"] = "Güney Kore",
        ["KP"] = "Kuzey Kore", ["IR"] = "İran", ["SG"] = "Singapur", ["HK"] = "Hong Kong", ["CA"] = "Kanada", ["BR"] = "Brezilya",
        ["UA"] = "Ukrayna", ["IL"] = "İsrail", ["AE"] = "BAE", ["SE"] = "İsveç", ["CH"] = "İsviçre", ["IT"] = "İtalya", ["ES"] = "İspanya",
        ["AU"] = "Avustralya", ["PL"] = "Polonya", ["FI"] = "Finlandiya", ["BG"] = "Bulgaristan", ["RO"] = "Romanya", ["LT"] = "Litvanya"
    };

    /// <summary>Ülke kodunun Türkçe adı; bilinmiyorsa kodun kendisi.</summary>
    public static string CountryName(string code) => Countries.TryGetValue(code, out var n) ? n : code;
}
