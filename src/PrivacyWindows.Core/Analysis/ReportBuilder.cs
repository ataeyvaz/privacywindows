using System.Net;
using System.Text;
using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Core.Analysis;

/// <summary>
/// Analiz sonucunu tek dosyalık, internetsiz açılan, düz Türkçe HTML rapora çevirir
/// (günlük/haftalık rapor: kim kameraya baktı, kim nereye ne kadar veri gönderdi).
/// </summary>
public static class ReportBuilder
{
    /// <summary>Raporu üretir.</summary>
    /// <param name="r">Analiz sonucu.</param>
    /// <param name="title">Başlık (ör. "Son 24 saat").</param>
    /// <param name="chainVerified">Zincir doğrulandıysa sonucu: true sağlam, false bozuk, null doğrulanmadı.</param>
    public static string Html(ActivityReport r, string title, bool? chainVerified = null)
    {
        var sb = new StringBuilder();
        string H(string? s) => WebUtility.HtmlEncode(s ?? "");
        string L(DateTime utc) => utc.ToLocalTime().ToString("dd.MM.yyyy HH:mm");

        sb.Append("<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\"><meta http-equiv=\"X-UA-Compatible\" content=\"IE=edge\">")
          .Append("<title>PrivacyWindows raporu</title><style>")
          .Append("body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1c1c1c;max-width:1000px}h1{font-size:22px;margin:0 0 4px}")
          .Append("h2{font-size:16px;border-bottom:1px solid #ccc;padding-bottom:4px;margin-top:28px}.sub{color:#666;font-size:13px}")
          .Append("table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;padding:5px 8px;border-bottom:1px solid #e3e3e3;vertical-align:top}")
          .Append("th{background:#f3f3f3}.num{text-align:right;white-space:nowrap}.b{padding:2px 6px;border-radius:3px;color:#fff;font-size:12px}")
          .Append(".u{background:#c62828}.d{background:#e68a00}.i{background:#2e7d9a}.ok{color:#2e8b57;font-weight:600}.bad{color:#c62828;font-weight:600}")
          .Append(".card{display:inline-block;border:1px solid #ddd;border-radius:6px;padding:8px 14px;margin:0 8px 8px 0;min-width:130px}.card b{display:block;font-size:20px}")
          .Append("</style></head><body>");

        sb.Append("<h1>PrivacyWindows — gizlilik raporu</h1><div class=\"sub\">")
          .Append(H(title)).Append(": ").Append(L(r.FromUtc)).Append(" – ").Append(L(r.ToUtc))
          .Append(" · bu rapor yalnızca bu bilgisayarda üretildi, hiçbir yere gönderilmedi</div>");

        // Özet kartları
        var h = r.Health;
        sb.Append("<h2>Özet</h2>");
        Card(sb, "İzleme", h.SilentNow ? "<span class=\"bad\">SESSİZ</span>" : "<span class=\"ok\">çalıştı</span>");
        Card(sb, "Kesinti", h.Gaps.Count == 0 ? "<span class=\"ok\">yok</span>" : $"<span class=\"bad\">{H(ActivityAnalyzer.Dur(h.Downtime))}</span>");
        Card(sb, "İnternete gönderilen", H(EventSummary.Bytes(r.TotalOut)));
        Card(sb, "İnternetten alınan", H(EventSummary.Bytes(r.TotalIn)));
        Card(sb, "Çalışan program", r.ProcessStarts.ToString("N0"));
        Card(sb, "Kamera/mik./konum", r.Access.Count.ToString());
        Card(sb, "Defter zinciri", chainVerified switch { true => "<span class=\"ok\">sağlam</span>", false => "<span class=\"bad\">BOZUK</span>", _ => "doğrulanmadı" });

        // Bulgular
        sb.Append("<h2>Dikkat edilecekler</h2>");
        var important = r.Findings.Where(f => f.Severity >= Severity.Dikkat).ToList();
        if (important.Count == 0) sb.Append("<p>Bu dönemde dikkat gerektiren bir bulgu yok.</p>");
        else
        {
            sb.Append("<table><tr><th></th><th>Bulgu</th><th>Açıklama</th></tr>");
            foreach (var f in important)
                sb.Append("<tr><td><span class=\"b ").Append(f.Severity == Severity.Uyari ? "u\">UYARI" : "d\">DİKKAT").Append("</span></td><td><b>")
                  .Append(H(f.Title)).Append("</b></td><td>").Append(H(f.Detail)).Append("</td></tr>");
            sb.Append("</table>");
        }

        // Kamera/mikrofon/konum
        sb.Append("<h2>Kamera, mikrofon ve konum kullanımı</h2>");
        if (r.Access.Count == 0) sb.Append("<p>Bu dönemde kayıtlı erişim yok.</p>");
        else
        {
            sb.Append("<table><tr><th>Başlangıç</th><th>Program</th><th>Ne</th><th class=\"num\">Süre</th></tr>");
            foreach (var a in r.Access.Take(100))
                sb.Append("<tr><td>").Append(L(a.StartUtc)).Append("</td><td>").Append(H(EventSummary.ShortName(a.App))).Append("</td><td>")
                  .Append(H(a.CapabilityName)).Append("</td><td class=\"num\">")
                  .Append(a.EndUtc is null ? "sürüyor" : H(ActivityAnalyzer.Dur(a.Duration(r.ToUtc)))).Append("</td></tr>");
            sb.Append("</table>");
        }

        // Veri gönderenler
        sb.Append("<h2>İnternete en çok veri gönderen programlar</h2><table><tr><th>Program</th><th>İmza</th><th class=\"num\">Gönderdi</th><th class=\"num\">Aldı</th><th>En çok konuştuğu yerler</th></tr>");
        foreach (var p in r.Programs.Values.Where(p => p.BytesOut + p.BytesIn > 0).OrderByDescending(p => p.BytesOut).Take(15))
        {
            var top = string.Join(", ", p.Domains.Values.OrderByDescending(d => d.BytesOut + d.BytesIn).Take(4).Select(d => d.Name));
            sb.Append("<tr><td>").Append(H(p.Name)).Append("</td><td>").Append(H(p.Signature is { } s ? ActivityAnalyzer.SigText(s, p.Image) : "bilinmiyor"))
              .Append("</td><td class=\"num\">").Append(H(EventSummary.Bytes(p.BytesOut))).Append("</td><td class=\"num\">")
              .Append(H(EventSummary.Bytes(p.BytesIn))).Append("</td><td>").Append(H(top)).Append("</td></tr>");
        }
        sb.Append("</table>");

        // İzleyiciler
        sb.Append("<h2>İzleme, reklam ve telemetri bağlantıları</h2>");
        var trackerRows = r.Programs.Values
            .SelectMany(p => p.TrackerDomains.Select(d => (Prog: p.Name, d.Name, Info: d.Tracker!, Out: d.BytesOut)))
            .OrderByDescending(x => x.Out).Take(40).ToList();
        if (trackerRows.Count == 0) sb.Append("<p>Bilinen bir izleme/reklam alan adına bağlantı görülmedi (liste kapsamlı değildir).</p>");
        else
        {
            sb.Append("<table><tr><th>Program</th><th>Alan adı</th><th>Tür / sahibi</th><th class=\"num\">Gönderdi</th></tr>");
            foreach (var x in trackerRows)
                sb.Append("<tr><td>").Append(H(x.Prog)).Append("</td><td>").Append(H(x.Name)).Append("</td><td>")
                  .Append(H(x.Info.CategoryName + " — " + x.Info.Owner)).Append("</td><td class=\"num\">").Append(H(EventSummary.Bytes(x.Out))).Append("</td></tr>");
            sb.Append("</table>");
        }

        // URL'ler
        sb.Append("<h2>Programların eriştiği adresler (URL)</h2>");
        var urlRows = r.Programs.Values.SelectMany(p => p.Urls.Values.Where(u => !u.IsCertInfrastructure).Select(u => (Prog: p.Name, U: u)))
            .OrderByDescending(x => x.U.LastUtc).Take(40).ToList();
        if (urlRows.Count == 0) sb.Append("<p>Bu dönemde kaydedilmiş adres yok.</p>");
        else
        {
            sb.Append("<table><tr><th>Program</th><th>Adres</th><th>Sorgu parametreleri</th><th class=\"num\">İstek</th></tr>");
            foreach (var x in urlRows)
                sb.Append("<tr><td>").Append(H(x.Prog)).Append("</td><td>").Append(H(x.U.Display)).Append("</td><td>")
                  .Append(H(string.Join(", ", x.U.QueryKeys))).Append("</td><td class=\"num\">").Append(x.U.Count).Append("</td></tr>");
            sb.Append("</table>");
        }
        sb.Append("<p class=\"sub\">Yalnızca WinINet/WinHTTP kullanan programlar görünür; Chrome/Firefox, curl, PowerShell 5.1, .NET ve Node istekleri görünmez. Sorgu değerleri, parolalar ve içerik kaydedilmez.</p>");

        // Kesintiler
        sb.Append("<h2>İzleme kesintileri</h2>");
        if (h.Gaps.Count == 0) sb.Append("<p>Kesinti yok.</p>");
        else
        {
            sb.Append("<table><tr><th>Başlangıç</th><th>Bitiş</th><th class=\"num\">Süre</th></tr>");
            foreach (var (from, to) in h.Gaps)
                sb.Append("<tr><td>").Append(L(from)).Append("</td><td>").Append(L(to)).Append("</td><td class=\"num\">")
                  .Append(H(ActivityAnalyzer.Dur(to - from))).Append("</td></tr>");
            sb.Append("</table>");
        }

        sb.Append("<p class=\"sub\" style=\"margin-top:30px\">Notlar: Alan adı listesi elle derlenmiştir ve kapsamlı değildir; listede olmayan bir adres 'güvenli' demek değildir. ")
          .Append("Bayt sayıları 5 dakikalık özetlerden toplanmıştır; yerel ağ ve kendi bilgisayarınızla yapılan trafik 'internet' sayılmaz. Raporun dayanağı, hash zincirli kanıt defteridir.</p>");
        sb.Append("</body></html>");
        return sb.ToString();

        static void Card(StringBuilder b, string label, string valueHtml) =>
            b.Append("<div class=\"card\">").Append(label).Append("<b>").Append(valueHtml).Append("</b></div>");
    }
}
