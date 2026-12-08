using System.Text.Json;

namespace PrivacyWindows.Core.Evidence;

/// <summary>
/// Defter kayıtlarını arayüz için okunur hale getirir: kategori ve tek satırlık Türkçe özet.
/// Yalnızca gösterim içindir; defterdeki ham kayıt değişmez, panelde ayrıca ham JSON gösterilir.
/// </summary>
public static class EventSummary
{
    /// <summary>Panel filtreleri: görünen ad → tür önekleri.</summary>
    public static readonly IReadOnlyList<(string Name, string[] Prefixes)> Categories =
    [
        ("Önemli (süreç ve kalp atışı hariç)", ["alert.", "privacy.", "net.", "dns.", "image.", "service.st", "service.un", "archive.", "session.", "persistence."]),
        ("Tümü (süreçler dahil)", []),
        ("Uyarılar", ["alert."]),
        ("Kamera / mikrofon / konum", ["privacy."]),
        ("Ağ", ["net."]),
        ("DNS", ["dns."]),
        ("Programlar (süreç)", ["process."]),
        ("İmzalar", ["image."]),
        ("Kalıcılık (başlangıç/görev/servis)", ["persistence."]),
        ("Servis ve izleyiciler", ["service.", "monitor."]),
    ];

    /// <summary>Türün kısa kategori adı (liste sütunu için).</summary>
    public static string CategoryOf(string kind) => kind switch
    {
        _ when kind.StartsWith("alert.", StringComparison.Ordinal) => "UYARI",
        _ when kind.StartsWith("privacy.", StringComparison.Ordinal) => "Gizlilik",
        _ when kind.StartsWith("net.", StringComparison.Ordinal) => "Ağ",
        _ when kind.StartsWith("dns.", StringComparison.Ordinal) => "DNS",
        _ when kind.StartsWith("process.", StringComparison.Ordinal) => "Süreç",
        _ when kind.StartsWith("image.", StringComparison.Ordinal) => "İmza",
        _ when kind.StartsWith("archive.", StringComparison.Ordinal) => "Arşiv",
        _ when kind.StartsWith("session.", StringComparison.Ordinal) => "Oturum",
        _ when kind.StartsWith("persistence.", StringComparison.Ordinal) => "Kalıcılık",
        _ when kind.StartsWith("service.", StringComparison.Ordinal) => "Servis",
        _ when kind.StartsWith("monitor.", StringComparison.Ordinal) => "İzleyici",
        _ => "Diğer"
    };

    /// <summary>
    /// Kayıt için tek satırlık özet. İçerik beklenmedik biçimdeyse çökmez, ham türü döndürür.
    /// </summary>
    public static string Describe(EvidenceEvent e)
    {
        try
        {
            using var doc = JsonDocument.Parse(e.Payload);
            var p = doc.RootElement;
            var exe = ShortName(e.Source);
            return e.Kind switch
            {
                "privacy.access.start" => $"{AppName(p, e.Source)} {Capability(p)} kullanmaya BAŞLADI",
                "privacy.access.stop" => $"{AppName(p, e.Source)} {Capability(p)} kullanmayı bıraktı" + Duration(p),
                "privacy.access.baseline" => $"{AppName(p, e.Source)} — son {Capability(p)} kullanımı (ilk tarama)",
                "privacy.access.removed" => $"{AppName(p, e.Source)} {Capability(p)} kullanım kaydı SİLİNDİ",
                "privacy.permission.change" => $"{AppName(p, e.Source)} {Capability(p)} izni: {Str(p, "previousPermission") ?? "?"} → {Str(p, "permission") ?? "?"}",
                "process.start" => $"{exe} başladı" + (Str(p, "parent") is { } parent ? $" (başlatan: {ShortName(parent)})" : ""),
                "process.stop" => $"{exe} kapandı",
                "net.flow" => $"{exe} → {Str(p, "domain") ?? Str(p, "remote")}:{Num(p, "port")}  ↑{Bytes(Num(p, "bytesOut"))} ↓{Bytes(Num(p, "bytesIn"))}",
                "net.url" => $"{exe} → {(Str(p, "scheme") is { } sc && sc != "?" ? sc + "://" : "")}{Str(p, "host")}{Str(p, "path")}  ({Num(p, "count")}×)",
                "net.connect" => $"{exe} bağlantı: {Str(p, "remote")}:{Num(p, "port")}",
                "dns.query" => $"{exe} sorguladı: {Str(p, "name")} ({Num(p, "count")}×)",
                "image.signature" => $"{exe}: {SignatureText(p)}",
                "alert.chain" => "⚠ " + (Str(p, "title") ?? "Şüpheli zincir") + " — " + string.Join(" → ", p.TryGetProperty("chain", out var ch) && ch.ValueKind == JsonValueKind.Array ? ch.EnumerateArray().Select(x => x.GetString() ?? "?") : []),
                "archive.seal" => $"Geçmiş arşivlendi: {Num(p, "rows"):N0} kayıt → {Str(p, "file")} ({Bytes(Num(p, "archiveBytes"))}); zincir mühürlendi",
                "archive.skipped" => "Arşiv isteği: arşivlenecek kadar eski kayıt yok",
                "archive.error" => "ARŞİVLEME BAŞARISIZ: " + (Str(p, "error") ?? "?"),
                "persistence.added" => $"Kalıcılık EKLENDİ ({Str(p, "type")}): {ShortName(Str(p, "name") ?? "?")} → {Str(p, "target")}",
                "persistence.changed" => $"Kalıcılık DEĞİŞTİ ({Str(p, "type")}): {ShortName(Str(p, "name") ?? "?")} → {Str(p, "target")}",
                "persistence.removed" => $"Kalıcılık silindi ({Str(p, "type")}): {ShortName(Str(p, "name") ?? "?")}",
                "persistence.baseline" => $"Kalıcılık ilk görüntüsü alındı ({Num(p, "count")} girdi)",
                "session.lock" => "Ekran KİLİTLENDİ",
                "session.unlock" => "Ekran kilidi açıldı",
                "service.start" => "İzleme servisi başladı",
                "service.stop" => "İzleme servisi DURDU",
                "service.uninstall" => "İzleme servisi KALDIRILIYOR",
                "service.heartbeat" => "Servis çalışıyor (kalp atışı)",
                _ => e.Kind
            };
        }
        catch (JsonException)
        {
            return e.Kind;
        }
    }

    /// <summary>Kullanıcının dikkatini çekmesi gereken kayıt mı? (tepsi balonu için)</summary>
    public static bool IsAlert(EvidenceEvent e) => e.Kind is
        "privacy.access.start" or "privacy.access.removed" or "privacy.permission.change"
        or "service.stop" or "service.uninstall" or "alert.chain" or "archive.error"
        or "persistence.added" or "persistence.changed";

    /// <summary>Exe yolundan dosya adı; ConsentStore'un '#' ayraçlı yollarını da çözer.</summary>
    public static string ShortName(string path)
    {
        if (string.IsNullOrEmpty(path)) return "?";
        var normalized = path.Replace('#', '\\').Replace('/', '\\');
        var idx = normalized.LastIndexOf('\\');
        return idx >= 0 && idx < normalized.Length - 1 ? normalized[(idx + 1)..] : normalized;
    }

    /// <summary>Bayt sayısını okunur yazar (1,2 MB gibi).</summary>
    public static string Bytes(long? b) => b switch
    {
        null => "?",
        < 1024 => $"{b} B",
        < 1024 * 1024 => $"{b / 1024.0:0.#} KB",
        < 1024L * 1024 * 1024 => $"{b / 1024.0 / 1024:0.#} MB",
        _ => $"{b / 1024.0 / 1024 / 1024:0.##} GB"
    };

    private static string AppName(JsonElement p, string source) => ShortName(Str(p, "app") ?? source);

    private static string Capability(JsonElement p) => Str(p, "capability") switch
    {
        "webcam" => "kamerayı",
        "microphone" => "mikrofonu",
        "location" => "konumu",
        { } other => PrivacyWindows.Core.Capability.CapabilityCatalog.Name(other) + " iznini",
        null => "?"
    };

    private static string Duration(JsonElement p) =>
        p.TryGetProperty("durationSec", out var d) && d.ValueKind == JsonValueKind.Number
            ? $" ({d.GetDouble():0.#} sn)" : "";

    private static string SignatureText(JsonElement p) => Str(p, "status") switch
    {
        "valid" => "imzalı — " + (Str(p, "signer") ?? "?") + (p.TryGetProperty("catalog", out var c) && c.ValueKind == JsonValueKind.True ? " (katalog)" : ""),
        "unsigned" => "İMZASIZ",
        "missing" => "dosya bulunamadı",
        { } s => $"{s} — {Str(p, "signer") ?? Str(p, "errorCode") ?? ""}",
        null => "?"
    };

    private static string? Str(JsonElement p, string name) =>
        p.ValueKind == JsonValueKind.Object && p.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
            ? v.GetString() : null;

    private static long? Num(JsonElement p, string name) =>
        p.ValueKind == JsonValueKind.Object && p.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n)
            ? n : null;
}
