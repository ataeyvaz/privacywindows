using System.IO.Compression;
using System.Net;
using System.Net.Sockets;

namespace PrivacyWindows.Core.Network;

/// <summary>Güncelleme sonucu.</summary>
/// <param name="Ok">Başarılı mı.</param>
/// <param name="Message">Kullanıcıya gösterilecek Türkçe açıklama.</param>
/// <param name="Ranges">Yazılan IPv4 aralığı sayısı (başarısızsa 0).</param>
public sealed record GeoUpdateResult(bool Ok, string Message, int Ranges);

/// <summary>
/// GeoIP veritabanını KULLANICI İSTEYİNCE günceller. Bu, uygulamanın yaptığı TEK elle başlatılan ağ isteğidir:
/// db-ip.com'dan (HTTPS) aylık "IP to Country Lite" dosyası indirilir. Hiçbir kullanıcı verisi gönderilmez; sunucu yalnızca
/// standart bir indirme isteği (bu bilgisayarın genel IP'si ve genel bir "PrivacyWindows" istemci adı) görür.
/// Dosya doğrulanmadan yazılmaz; yazılırsa %LOCALAPPDATA%\PrivacyWindows\geoip.csv olur ve gömülü veritabanının önüne geçer.
/// Otomatik/arka plan güncelleme YOKTUR.
/// </summary>
public static class GeoIpUpdater
{
    private const long MaxDownloadBytes = 40L * 1024 * 1024;

    /// <summary>Güncelleme dosyasının yazılacağı yol (kullanıcı klasörü; yönetici gerekmez).</summary>
    public static string TargetPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PrivacyWindows", "geoip.csv");

    /// <summary>İndirilecek adresler: bu ay, olmazsa geçen ay (dosya ayın başında yayımlanır).</summary>
    public static IReadOnlyList<Uri> Candidates(DateTime nowUtc) =>
    [
        new($"https://download.db-ip.com/free/dbip-country-lite-{nowUtc:yyyy-MM}.csv.gz"),
        new($"https://download.db-ip.com/free/dbip-country-lite-{nowUtc.AddMonths(-1):yyyy-MM}.csv.gz")
    ];

    /// <summary>
    /// gzip'li CSV akışını okur, yalnızca geçerli IPv4 satırlarını "başlangıç,bitiş,ÜLKE" olarak döndürür (ZZ ve IPv6 atılır).
    /// Saf mantık: ağ yok, test edilebilir.
    /// </summary>
    public static List<string> FilterV4(Stream gz)
    {
        var lines = new List<string>(400_000);
        using var s = new GZipStream(gz, CompressionMode.Decompress);
        using var r = new StreamReader(s);
        while (r.ReadLine() is { } line)
        {
            var p = line.Split(',');
            if (p.Length < 3 || p[0].Contains(':')) continue;
            var cc = p[2].Trim('"', ' ');
            if (cc.Length != 2 || cc == "ZZ") continue;
            if (!IPAddress.TryParse(p[0].Trim('"', ' '), out var a) || a.AddressFamily != AddressFamily.InterNetwork) continue;
            if (!IPAddress.TryParse(p[1].Trim('"', ' '), out var b) || b.AddressFamily != AddressFamily.InterNetwork) continue;
            lines.Add($"{a},{b},{cc.ToUpperInvariant()}");
        }
        return lines;
    }

    /// <summary>
    /// İndirir, doğrular (en az 100 bin aralık, bilinen bir adres beklenen ülkeye düşmeli) ve ancak sonra dosyayı değiştirir.
    /// Hata olursa mevcut veritabanı aynen kalır.
    /// </summary>
    public static async Task<GeoUpdateResult> UpdateAsync(CancellationToken ct = default)
    {
        using var http = new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }) { Timeout = TimeSpan.FromSeconds(90) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("PrivacyWindows");
        string? lastError = null;
        foreach (var uri in Candidates(DateTime.UtcNow))
        {
            try
            {
                using var resp = await http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead, ct);
                if (resp.StatusCode == HttpStatusCode.NotFound) { lastError = "bu ayın dosyası henüz yayımlanmamış"; continue; }
                if (!resp.IsSuccessStatusCode) { lastError = $"sunucu {(int)resp.StatusCode} döndürdü"; continue; }
                if (resp.Content.Headers.ContentLength is > MaxDownloadBytes) { lastError = "dosya beklenenden büyük"; continue; }

                using var ms = new MemoryStream();
                await using (var net = await resp.Content.ReadAsStreamAsync(ct))
                {
                    var buf = new byte[81920]; int n;
                    while ((n = await net.ReadAsync(buf, ct)) > 0)
                    {
                        ms.Write(buf, 0, n);
                        if (ms.Length > MaxDownloadBytes) { lastError = "dosya beklenenden büyük"; break; }
                    }
                }
                if (ms.Length > MaxDownloadBytes) continue;
                ms.Position = 0;
                var lines = FilterV4(ms);
                var check = GeoIpDatabase.Load(lines);
                if (lines.Count < 100_000 || check.Lookup("8.8.8.8") != "US")
                { lastError = "indirilen dosya doğrulamayı geçemedi"; continue; }

                Directory.CreateDirectory(Path.GetDirectoryName(TargetPath)!);
                var tmp = TargetPath + ".tmp";
                await File.WriteAllLinesAsync(tmp, lines, ct);
                File.Move(tmp, TargetPath, overwrite: true);
                return new GeoUpdateResult(true, $"Güncellendi ({Path.GetFileName(uri.AbsolutePath)}): {lines.Count:N0} IPv4 aralığı.", lines.Count);
            }
            catch (OperationCanceledException) { return new GeoUpdateResult(false, "İptal edildi ya da zaman aşımı; mevcut veritabanı değişmedi.", 0); }
            catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or UnauthorizedAccessException)
            { lastError = ex.Message; }
        }
        return new GeoUpdateResult(false, $"Güncellenemedi ({lastError}); mevcut veritabanı değişmedi.", 0);
    }
}
