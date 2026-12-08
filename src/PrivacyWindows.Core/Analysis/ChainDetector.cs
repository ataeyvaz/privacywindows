using System.Text.Json;
using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Core.Analysis;

/// <summary>Bir şüpheli süreç zinciri bulgusu.</summary>
/// <param name="Key">Aynı bulguyu tekrar yazmamak için benzersiz anahtar.</param>
/// <param name="Severity">"uyari" (güçlü şüphe) ya da "dikkat".</param>
/// <param name="Rule">Kural adı (makine okur).</param>
/// <param name="Title">Kısa başlık.</param>
/// <param name="Detail">Düz Türkçe açıklama.</param>
/// <param name="Chain">Zincirdeki exe adları, başlatandan başlatılana.</param>
/// <param name="Pids">Zincirdeki süreç kimlikleri.</param>
/// <param name="TimestampTicks">Zincirin son halkasının başladığı an (UTC tick).</param>
/// <param name="SourceImage">Defter kaydının kaynağı olacak exe yolu (zincirdeki kabuk).</param>
public sealed record ChainFinding(string Key, string Severity, string Rule, string Title, string Detail,
    string[] Chain, int[] Pids, long TimestampTicks, string SourceImage);

/// <summary>
/// Süreç başlatma kayıtlarında "kopyala-yapıştır" (ClickFix) ve makro tipi saldırı zincirlerini arar.
/// Komut satırı argümanları toplanmadığı için yalnızca <b>kim kimi başlattı</b> bilgisine dayanır;
/// bu yüzden bulgular "şüphe"dir, kesin hüküm değildir ve meşru kullanımda da tetiklenebilir.
/// Saf mantıktır (ETW/registry yok); servis ve testler aynı kodu kullanır.
/// </summary>
public static class ChainDetector
{
    /// <summary>Zincirdeki halkaların birbirinden en fazla ne kadar sonra başlayabileceği.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromSeconds(120);

    private static readonly HashSet<string> Shells = new(StringComparer.OrdinalIgnoreCase) { "cmd.exe", "powershell.exe", "pwsh.exe" };
    private static readonly HashSet<string> Droppers = new(StringComparer.OrdinalIgnoreCase)
    {
        "curl.exe", "certutil.exe", "bitsadmin.exe", "powershell.exe", "pwsh.exe", "mshta.exe",
        "wscript.exe", "cscript.exe", "rundll32.exe", "regsvr32.exe"
    };
    private static readonly HashSet<string> OfficeApps = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "onenote.exe"
    };
    private static readonly HashSet<string> Browsers = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe"
    };
    private static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe", "wscript.exe", "cscript.exe"
    };

    private sealed record Proc(int Pid, int ParentPid, string Image, string Name, string ParentName, long Ticks);

    /// <summary>
    /// Verilen "process.start" kayıtlarını tarar. Kayıtlar zaman sırasıyla ya da karışık olabilir.
    /// </summary>
    public static List<ChainFinding> Detect(IEnumerable<EvidenceEvent> processStarts)
    {
        var procs = new List<Proc>();
        foreach (var e in processStarts)
        {
            if (e.Kind != "process.start") continue;
            try
            {
                using var doc = JsonDocument.Parse(e.Payload);
                var p = doc.RootElement;
                var pid = p.TryGetProperty("pid", out var a) && a.TryGetInt32(out var pi) ? pi : 0;
                var ppid = p.TryGetProperty("parentPid", out var b) && b.TryGetInt32(out var ppi) ? ppi : 0;
                var parent = p.TryGetProperty("parent", out var c) && c.ValueKind == JsonValueKind.String ? c.GetString() ?? "" : "";
                if (pid == 0) continue;
                procs.Add(new Proc(pid, ppid, e.Source, EventSummary.ShortName(e.Source), EventSummary.ShortName(parent), e.TimestampUtcTicks));
            }
            catch (JsonException) { }
        }
        procs.Sort((x, y) => x.Ticks.CompareTo(y.Ticks));

        var result = new List<ChainFinding>();
        var window = Window.Ticks;

        // Kural A: explorer → (cmd|powershell) → indirici/yorumlayıcı(lar).
        foreach (var shell in procs.Where(p => Shells.Contains(p.Name) && p.ParentName.Equals("explorer.exe", StringComparison.OrdinalIgnoreCase)))
        {
            var kids = procs.Where(c => c.ParentPid == shell.Pid && c.Ticks >= shell.Ticks && c.Ticks - shell.Ticks <= window && Droppers.Contains(c.Name))
                .DistinctBy(c => c.Name, StringComparer.OrdinalIgnoreCase).ToList();
            if (kids.Count == 0) continue;
            var names = string.Join(" + ", kids.Select(k => k.Name));
            var strong = kids.Count >= 2;
            result.Add(new ChainFinding(
                $"clickfix:{shell.Pid}:{shell.Ticks}:{kids.Count}",
                strong ? "uyari" : "dikkat", "clickfix",
                strong ? "Kopyala-yapıştır saldırısına benzer zincir" : "Komut penceresinden indirici çalıştırıldı",
                $"explorer.exe → {shell.Name} → {names}. Bir sahte web sayfasının panoya koyduğu komutu Çalıştır/Terminal'e yapıştırmak tam olarak böyle bir zincir üretir. "
                + "Bu komutu kendiniz bilerek yazmadıysanız: işlemi durdurun, internet bağlantısını kesin ve defterdeki ağ kayıtlarına bakın.",
                ["explorer.exe", shell.Name, .. kids.Select(k => k.Name)],
                [shell.Pid, .. kids.Select(k => k.Pid)],
                kids.Max(k => k.Ticks), shell.Image));
        }

        // Kural B: Office programı komut yorumlayıcı/indirici başlattı (makro).
        foreach (var c in procs.Where(p => (Shells.Contains(p.Name) || Droppers.Contains(p.Name)) && OfficeApps.Contains(p.ParentName)))
            result.Add(new ChainFinding($"office:{c.Pid}:{c.Ticks}", "uyari", "office-spawn",
                "Ofis programı komut çalıştırdı",
                $"{c.ParentName} → {c.Name}. Word/Excel gibi programlar normalde komut satırı açmaz; bu, kötü amaçlı bir belge makrosunun belirtisi olabilir.",
                [c.ParentName, c.Name], [c.ParentPid, c.Pid], c.Ticks, c.Image));

        // Kural C: Tarayıcı doğrudan komut yorumlayıcı başlattı.
        foreach (var c in procs.Where(p => ScriptHosts.Contains(p.Name) && Browsers.Contains(p.ParentName)))
            result.Add(new ChainFinding($"browser:{c.Pid}:{c.Ticks}", "dikkat", "browser-spawn",
                "Tarayıcı komut yorumlayıcı başlattı",
                $"{c.ParentName} → {c.Name}. Tarayıcılar normalde komut satırı açmaz; bir indirilen dosya ya da sayfa bunu tetiklemiş olabilir.",
                [c.ParentName, c.Name], [c.ParentPid, c.Pid], c.Ticks, c.Image));

        return result;
    }
}
