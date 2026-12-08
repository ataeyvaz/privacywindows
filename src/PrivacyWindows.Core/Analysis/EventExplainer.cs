using System.Text.Json;
using PrivacyWindows.Core.Evidence;
using PrivacyWindows.Core.Signatures;

namespace PrivacyWindows.Core.Analysis;

/// <summary>
/// Tek bir defter kaydını "bu ne demek, endişelenmeli miyim?" biçiminde düz Türkçe açıklar.
/// Yalnızca yorumdur; kanıt olan ham kayıt değişmez.
/// </summary>
public static class EventExplainer
{
    /// <summary>Kaydın açıklamasını döndürür (açıklanacak bir şey yoksa boş metin).</summary>
    /// <param name="e">Defter kaydı.</param>
    /// <param name="signatures">Exe imzaları (yoksa null).</param>
    public static string Explain(EvidenceEvent e, IReadOnlyDictionary<string, ImageSignature>? signatures = null)
    {
        try
        {
            using var doc = JsonDocument.Parse(e.Payload);
            var p = doc.RootElement;
            var name = EventSummary.ShortName(e.Source);
            return e.Kind switch
            {
                "net.flow" => ExplainFlow(p, name),
                "dns.query" => ExplainDns(p, name),
                "net.url" => $"{name}, 5 dk içinde {Str(p, "host")}{Str(p, "path")} adresine {Num(p, "count")} istek yaptı ({(Str(p, "via") == "wininet" ? "WinINet" : "WinHTTP")} üzerinden, şifrelemeden önce görüldü). "
                    + "Gizlilik için sorgu DEĞERLERİ, kullanıcı:parola ve uzun rastgele yol parçaları kaydedilmez; yalnızca parametre adları tutulur. İçerik (gövde) hiç toplanmaz. "
                    + "Not: yalnızca WinINet/WinHTTP kullanan programlar görünür; Chrome/Firefox, curl, PowerShell 5.1, .NET ve Node uygulamalarının adresleri bu kayıtta yoktur.",
                "process.start" => $"{name} çalışmaya başladı"
                    + (Str(p, "parent") is { Length: > 0 } par ? $"; onu {EventSummary.ShortName(par)} başlattı." : ".")
                    + Sig(e.Source, signatures),
                "process.stop" => $"{name} kapandı.",
                "privacy.access.start" => $"{name}, {Cap(p)} kullanmaya başladı. Windows bu erişimi kaydeder; ekranda kamera ışığı/mikrofon simgesi görünebilir. Bu programı o sırada siz kullanmıyorsanız dikkat edin." + Sig(Str(p, "app")?.Replace('#', '\\') ?? e.Source, signatures),
                "privacy.access.stop" => $"{name}, {Cap(p)} kullanmayı bıraktı.",
                "privacy.access.baseline" => $"İzleme başlarken {name} programının {Cap(p)} için en son ne zaman kullandığı kaydedildi (geçmiş bilgi).",
                "privacy.access.removed" => $"{name} programının {Cap(p)} kullanım geçmişi Windows'tan silindi. Program kaldırıldıysa normaldir; değilse biri izini siliyor olabilir.",
                "privacy.permission.change" => $"{name} programının {Cap(p)} izni değişti: {Str(p, "previousPermission") ?? "?"} → {Str(p, "permission") ?? "?"}.",
                "image.signature" => ExplainSig(p, name),
                "service.start" => "İzleme servisi başladı. Önceki kapanma kaydı yoksa bilgisayar ani kapanmış ya da servis zorla durdurulmuş olabilir.",
                "service.stop" => "İzleme servisi durdu. Bu süre boyunca olanlar kaydedilmez; kalp atışı boşluğu bunu gösterir.",
                "service.uninstall" => "İzleme servisi kaldırma betiğiyle kaldırılıyor (kaldıran: " + (Str(p, "requestedBy") ?? "?") + ").",
                "service.heartbeat" => "Servisin 'çalışıyorum' işareti (dakikada bir). Bu kayıtların kesilmesi izlemenin durduğunu gösterir.",
                "archive.seal" => "Eski kayıtlar silinmeden sıkıştırılmış arşiv dosyasına taşındı ve zincire bu mühür eklendi. Mühür, arşivin SHA-256'sını ve zincirin devam noktasını taşır; 'Defteri doğrula' arşivleri de denetler.",
                "archive.skipped" => "Arşivleme istendi ama seçilen süreden eski kayıt yoktu; hiçbir şey değişmedi.",
                "archive.error" => "Arşivleme başarısız oldu; hiçbir kayıt silinmedi (arşiv ancak sorunsuz tamamlanırsa kayıtlar defterden kalkar).",
                "alert.chain" => Str(p, "detail") ?? "",
                "monitor.etw.stats" => "ETW izleyicisinin istatistiği. 'lostEvents' sıfırdan büyükse yoğunluk yüzünden bazı olaylar kaçmış demektir.",
                _ => ""
            };
        }
        catch (JsonException) { return ""; }
    }

    private static string ExplainFlow(JsonElement p, string name)
    {
        var remote = Str(p, "remote") ?? "?";
        var domain = Str(p, "domain");
        var port = Num(p, "port");
        var local = ActivityAnalyzer.IsLocalAddress(remote);
        var where = domain is not null ? $"{domain} ({remote})" : remote;
        var s = $"{name}, {where} adresine port {port} üzerinden bağlandı; 5 dk içinde {EventSummary.Bytes(Num(p, "bytesOut"))} gönderdi, {EventSummary.Bytes(Num(p, "bytesIn"))} aldı.";
        if (local) return s + " Bu adres kendi bilgisayarınızda/yerel ağınızda; internete çıkmıyor.";
        if (TrackerList.Classify(domain) is { } t)
            s += $" {domain} bir {t.CategoryName.ToLowerInvariant()} alan adı ({t.Owner}): {t.Explanation}.";
        if (domain is not null && p.TryGetProperty("domainFromSameApp", out var same) && same.ValueKind == JsonValueKind.False)
            s += " (Alan adı başka bir programın DNS sorgusundan eşlendi; kesin olmayabilir.)";
        if (domain is null) s += " Alan adı bilinmiyor (şifreli DNS/doğrudan IP olabilir).";
        return s;
    }

    private static string ExplainDns(JsonElement p, string name)
    {
        var domain = Str(p, "name");
        var s = $"{name}, {domain} adının IP karşılığını {Num(p, "count")} kez sordu (bağlanmadan önceki adım).";
        if (TrackerList.Classify(domain) is { } t)
            s += $" Bu bir {t.CategoryName.ToLowerInvariant()} alan adı ({t.Owner}): {t.Explanation}.";
        return s;
    }

    private static string ExplainSig(JsonElement p, string name) => Str(p, "status") switch
    {
        SignatureStatus.Valid => $"{name} geçerli dijital imzaya sahip; yayımcı: {Str(p, "signer") ?? "?"}. İmza, dosyanın yayımcıdan sonra değişmediğini gösterir (yayımcının iyi niyetli olduğunu değil).",
        SignatureStatus.Unsigned => $"{name} dijital imzasız. Küçük/kişisel yazılımlarda yaygındır ama kimin yazdığı doğrulanamaz.",
        SignatureStatus.Tampered => $"{name} imzalandıktan sonra DEĞİŞTİRİLMİŞ. Bu en şüpheli durumdur: virüs bulaşmış ya da kurcalanmış olabilir.",
        SignatureStatus.Untrusted => $"{name} güvenilmeyen bir sertifikayla imzalı.",
        SignatureStatus.Expired => $"{name} süresi dolmuş sertifikayla imzalı (eski yazılımlarda olağan).",
        SignatureStatus.Missing => $"{name} çalıştıktan hemen sonra diskten silinmiş olabilir (zararlılarda görülen bir davranış).",
        _ => $"{name} imzası doğrulanamadı."
    };

    private static string Sig(string path, IReadOnlyDictionary<string, ImageSignature>? sigs) =>
        sigs is not null && sigs.TryGetValue(path, out var s) ? " İmza: " + ActivityAnalyzer.SigText(s) + "." : "";

    private static string Cap(JsonElement p) => Str(p, "capability") switch
    {
        "webcam" => "kamerayı", "microphone" => "mikrofonu", "location" => "konumu", { } o => o, _ => "?"
    };

    private static string? Str(JsonElement p, string n) =>
        p.ValueKind == JsonValueKind.Object && p.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static long Num(JsonElement p, string n) =>
        p.ValueKind == JsonValueKind.Object && p.TryGetProperty(n, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var x) ? x : 0;
}
