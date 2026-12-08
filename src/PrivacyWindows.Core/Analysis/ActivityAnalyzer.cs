using System.Globalization;
using System.Net;
using System.Text.Json;
using PrivacyWindows.Core.Evidence;
using PrivacyWindows.Core.Signatures;

namespace PrivacyWindows.Core.Analysis;

/// <summary>
/// Defter kayıtlarını (ham olaylar) kullanıcının anlayacağı bir özete çevirir: hangi program ne kadar veri
/// gönderdi/aldı, hangi alan adlarıyla konuştu, kamera/mikrofon/konumu kim kullandı, servis kesintisi oldu mu,
/// dikkat edilmesi gereken bulgular. Saf mantıktır: dosya/registry/ETW yok, kolayca test edilir.
/// </summary>
public static class ActivityAnalyzer
{
    /// <summary>Kalp atışları arasındaki bu süreden uzun boşluk "kesinti" sayılır (kalp atışı 1 dk'dadır).</summary>
    public static readonly TimeSpan GapThreshold = TimeSpan.FromMinutes(3);

    /// <summary>Bir programın "çok veri gönderdi" sayılması için alt sınır (bayt).</summary>
    public const long HeavyUploadBytes = 5L * 1024 * 1024;

    /// <summary>Kendi bileşenlerimiz (imzasızlık uyarısı verilmez; kod imzalama sonraya bırakıldı).</summary>
    private static readonly HashSet<string> OwnExecutables = new(StringComparer.OrdinalIgnoreCase)
    {
        "PrivacyWindows.Service.exe", "PrivacyWindows.Tray.exe"
    };

    /// <summary>
    /// Analizi yapar.
    /// </summary>
    /// <param name="events">Dönemdeki kayıtlar (sırası önemsiz).</param>
    /// <param name="signatures">Exe yolu → en güncel imza kaydı (dönem dışı olabilir).</param>
    /// <param name="fromUtc">Dönem başı.</param>
    /// <param name="toUtc">Dönem sonu (genelde şimdi).</param>
    public static ActivityReport Analyze(IEnumerable<EvidenceEvent> events,
        IReadOnlyDictionary<string, ImageSignature> signatures, DateTime fromUtc, DateTime toUtc)
    {
        var report = new ActivityReport { FromUtc = fromUtc, ToUtc = toUtc };
        var ordered = events.OrderBy(e => e.Id).ToList();
        report.Records = ordered.Count;

        ProgramActivity Prog(string image)
        {
            if (!report.Programs.TryGetValue(image, out var p))
                report.Programs[image] = p = new ProgramActivity { Image = image };
            return p;
        }

        var open = new Dictionary<string, AccessSession>();
        var serviceTimes = new List<DateTime>();
        var chainAlerts = new List<EvidenceEvent>();

        foreach (var e in ordered)
        {
            var when = new DateTime(e.TimestampUtcTicks, DateTimeKind.Utc);
            JsonElement p;
            try { p = JsonDocument.Parse(e.Payload).RootElement; }
            catch (JsonException) { continue; }

            switch (e.Kind)
            {
                case "net.flow":
                {
                    var prog = Prog(e.Source);
                    prog.Flows++;
                    var bout = Long(p, "bytesOut");
                    var bin = Long(p, "bytesIn");
                    var remote = Str(p, "remote") ?? "?";
                    if (IsLocalAddress(remote)) { prog.LocalBytes += bout + bin; break; }
                    prog.BytesOut += bout;
                    prog.BytesIn += bin;
                    var domain = Str(p, "domain");
                    var name = domain ?? remote;
                    if (!prog.Domains.TryGetValue(name, out var use))
                        prog.Domains[name] = use = new DomainUse { Name = name, IsDomain = domain is not null, Tracker = TrackerList.Classify(domain) };
                    use.BytesOut += bout;
                    use.BytesIn += bin;
                    break;
                }
                case "net.url":
                {
                    var host = Str(p, "host");
                    if (host is null) break;
                    var prog = Prog(e.Source);
                    var u = new UrlUse { Scheme = Str(p, "scheme") ?? "?", Host = host, Path = Str(p, "path") ?? "/" };
                    if (!prog.Urls.TryGetValue(u.Display, out var existing)) prog.Urls[u.Display] = existing = u;
                    existing.Count += (int)Math.Max(1, Long(p, "count"));
                    existing.Via = Str(p, "via") ?? existing.Via;
                    existing.LastUtc = when;
                    if (p.TryGetProperty("queryKeys", out var qk) && qk.ValueKind == JsonValueKind.Array)
                        foreach (var k in qk.EnumerateArray()) if (k.GetString() is { } ks) existing.QueryKeys.Add(ks);
                    break;
                }
                case "dns.query":
                {
                    var name = Str(p, "name");
                    if (name is null) break;
                    var prog = Prog(e.Source);
                    prog.DnsQueries[name] = prog.DnsQueries.GetValueOrDefault(name) + (int)Math.Max(1, Long(p, "count"));
                    break;
                }
                case "process.start":
                {
                    report.ProcessStarts++;
                    var prog = Prog(e.Source);
                    prog.Starts++;
                    if (Str(p, "parent") is { Length: > 0 } parent)
                    {
                        var pn = EventSummary.ShortName(parent);
                        prog.Parents[pn] = prog.Parents.GetValueOrDefault(pn) + 1;
                    }
                    break;
                }
                case "privacy.access.start":
                case "privacy.access.stop":
                {
                    var app = (Str(p, "app") ?? e.Source).Replace('#', '\\');
                    var cap = Str(p, "capability") ?? "?";
                    var key = $"{Str(p, "hive")}|{cap}|{app}";
                    var start = Time(p, "startUtc") ?? when;
                    if (e.Kind == "privacy.access.start")
                    {
                        open[key] = new AccessSession(app, cap, start, null);
                    }
                    else
                    {
                        var s = open.Remove(key, out var o) ? o with { EndUtc = Time(p, "stopUtc") ?? when } : new AccessSession(app, cap, start, Time(p, "stopUtc") ?? when);
                        report.Access.Add(s);
                    }
                    break;
                }
                case "alert.chain":
                    chainAlerts.Add(e);
                    break;
                case "service.heartbeat":
                    report.Health.Heartbeats++;
                    report.Health.LastHeartbeatUtc = when;
                    serviceTimes.Add(when);
                    break;
                case "service.start":
                    report.Health.Starts++;
                    serviceTimes.Add(when);
                    break;
                case "service.stop":
                case "service.uninstall":
                    if (e.Kind == "service.stop") report.Health.Stops++;
                    report.Health.StopTimes.Add(when);
                    serviceTimes.Add(when);
                    break;
            }
        }

        report.Access.AddRange(open.Values); // henüz kapanmamış (sürüyor)
        report.Access.Sort((a, b) => b.StartUtc.CompareTo(a.StartUtc));
        foreach (var s in report.Access) Prog(s.App).Access.Add(s);

        foreach (var (path, prog) in report.Programs)
            if (signatures.TryGetValue(path, out var sig)) prog.Signature = sig;

        ComputeHealth(report, serviceTimes);
        BuildFindings(report, chainAlerts);
        return report;
    }

    private static void ComputeHealth(ActivityReport report, List<DateTime> times)
    {
        times.Sort();
        for (var i = 1; i < times.Count; i++)
            if (times[i] - times[i - 1] > GapThreshold)
                report.Health.Gaps.Add((times[i - 1], times[i]));
        if (times.Count > 0)
        {
            var last = times[^1];
            if (report.ToUtc - last > GapThreshold)
            {
                report.Health.SilentNow = true;
                report.Health.Gaps.Add((last, report.ToUtc));
            }
        }
    }

    private static void BuildFindings(ActivityReport report, List<EvidenceEvent> chainAlerts)
    {
        var f = report.Findings;
        var now = report.ToUtc;

        foreach (var e in chainAlerts)
        {
            try
            {
                var p = JsonDocument.Parse(e.Payload).RootElement;
                f.Add(new Finding(Str(p, "severity") == "uyari" ? Severity.Uyari : Severity.Dikkat,
                    Str(p, "title") ?? "Şüpheli zincir", Str(p, "detail") ?? "", e.Source,
                    new DateTime(e.TimestampUtcTicks, DateTimeKind.Utc)));
            }
            catch (JsonException) { }
        }

        foreach (var (from, to) in report.Health.Gaps)
        {
            // Boşluğun hemen başında düzgün kapanış kaydı varsa: bilgisayar kapatıldı / servis kontrollü durdu.
            var clean = report.Health.StopTimes.Any(t => t >= from && t <= from.AddSeconds(30));
            var stillOpen = to >= report.ToUtc; // boşluk hâlâ sürüyor
            f.Add(new Finding(clean && !stillOpen ? Severity.Bilgi : Severity.Dikkat,
                (clean ? "İzleme duruş süresi: " : "İzleme kesintisi (kapanış kaydı YOK): ") + Dur(to - from),
                $"{from.ToLocalTime():dd.MM HH:mm} – {to.ToLocalTime():dd.MM HH:mm} arasında servisten kalp atışı gelmedi. "
                + (clean
                    ? "Başında düzgün bir durma kaydı var: bilgisayar kapatıldı/yeniden başlatıldı ya da servis kontrollü durduruldu. "
                    : "Başında durma kaydı yok: bilgisayar uykuya/hazırda beklemeye alınmış ya da Windows'un hızlı başlatmasıyla kapatılmış olabilir (bunlar kayıt bırakmaz); elektrik kesintisi, çökme ya da servisin zorla sonlandırılması da olabilir. Beklenmedik bir saatse araştırın. ")
                + "Bu sürede olanlar kaydedilmedi.",
                null, from));
        }

        foreach (var prog in report.Programs.Values)
        {
            var sigStatus = prog.Signature?.Status;
            var own = OwnExecutables.Contains(prog.Name);
            // Mağaza (MSIX) paketleri imzayı exe'de değil pakette taşır: "imzasız" görünmeleri yanlış alarmdır.
            var packaged = IsPackagedAppPath(prog.Image) && sigStatus is SignatureStatus.Unsigned;
            var badSig = !own && !packaged && sigStatus is SignatureStatus.Unsigned or SignatureStatus.Tampered or SignatureStatus.Untrusted;
            var ran = prog.Starts > 0 || prog.Flows > 0;

            // Kamera/mikrofon/konum: program başına yetenek başına özet.
            foreach (var g in prog.Access.GroupBy(a => a.Capability))
            {
                var total = TimeSpan.FromSeconds(g.Sum(a => a.Duration(now).TotalSeconds));
                var cap = g.First().CapabilityName;
                var sev = badSig ? Severity.Uyari : Severity.Bilgi;
                f.Add(new Finding(sev,
                    $"{prog.Name} {Acc(cap)} kullandı ({g.Count()} kez, toplam {Dur(total)})",
                    badSig
                        ? $"Bu program {SigText(prog.Signature!)}. İmzasız/doğrulanamayan bir programın {cap} kullanması risklidir; tanımıyorsanız kaldırmayı düşünün."
                        : $"Son kullanım: {g.Max(a => a.StartUtc).ToLocalTime():dd.MM HH:mm}. Bu programı bilerek kullanıyorsanız sorun yok.",
                    prog.Image, g.Max(a => a.StartUtc)));
            }

            if (ran && sigStatus == SignatureStatus.Tampered && !own)
                f.Add(new Finding(Severity.Uyari, $"{prog.Name}: imzadan sonra DEĞİŞTİRİLMİŞ",
                    "Dosya imzalandıktan sonra değiştirilmiş. Bu, virüs bulaşmasının ya da kurcalamanın tipik belirtisidir.", prog.Image, null));
            else if (ran && badSig && prog.BytesOut + prog.BytesIn > 0)
                f.Add(new Finding(Severity.Dikkat, $"{prog.Name}: {SigText(prog.Signature!)} ve internete bağlandı",
                    $"{ExtraBytes(prog.BytesOut)} gönderdi, {ExtraBytes(prog.BytesIn)} aldı. Tanımadığınız bir programsa araştırın; küçük/kişisel yazılımlar çoğu zaman imzasızdır.",
                    prog.Image, null));

            if (prog.BytesOut >= HeavyUploadBytes && prog.BytesOut >= 2 * prog.BytesIn)
            {
                var top = string.Join(", ", prog.Domains.Values.OrderByDescending(d => d.BytesOut).Take(3).Select(d => $"{d.Name} ({ExtraBytes(d.BytesOut)})"));
                f.Add(new Finding(Severity.Dikkat, $"{prog.Name} internete çok veri gönderdi: {ExtraBytes(prog.BytesOut)}",
                    $"Aldığından ({ExtraBytes(prog.BytesIn)}) belirgin biçimde fazla gönderdi. En çok gittiği yerler: {top}. "
                    + "Dosya yükleme/yedekleme/görüşme gibi bilerek yaptığınız bir işse normaldir; değilse inceleyin.",
                    prog.Image, null));
            }

            AddUrlFindings(f, prog);

            var trackers = prog.TrackerDomains.ToList();
            var dnsOnly = prog.TrackerDnsOnly.ToList();
            if (trackers.Count + dnsOnly.Count > 0)
            {
                var items = trackers.Select(t => $"{t.Name} ({t.Tracker!.Owner}, {t.Tracker.CategoryName.ToLowerInvariant()})")
                    .Concat(dnsOnly.Select(n => $"{n} ({TrackerList.Classify(n)!.Owner}, {TrackerList.Classify(n)!.CategoryName.ToLowerInvariant()}; yalnızca DNS)"))
                    .Take(6);
                var count = trackers.Count + dnsOnly.Count;
                var heavy = trackers.Count(t => t.Tracker!.Category is TrackerCategory.Reklam or TrackerCategory.Analitik or TrackerCategory.SosyalIzleme) >= 3;
                f.Add(new Finding(heavy ? Severity.Dikkat : Severity.Bilgi,
                    $"{prog.Name} {count} izleme/telemetri alan adıyla konuştu",
                    string.Join("; ", items) + (count > 6 ? $"; … (+{count - 6})" : "")
                    + ". Bunlar programın sizin hakkınızda kullanım verisi topladığı ya da reklam gösterdiği servislerdir.",
                    prog.Image, null));
            }
        }

        f.Sort((a, b) =>
        {
            var c = b.Severity.CompareTo(a.Severity);
            return c != 0 ? c : Nullable.Compare(b.TimeUtc, a.TimeUtc);
        });
    }

    private static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe", "cscript.exe", "certutil.exe",
        "bitsadmin.exe", "rundll32.exe", "regsvr32.exe", "curl.exe", "msiexec.exe"
    };
    private static readonly string[] ExecutableExtensions = [".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".scr", ".msi", ".jar", ".lnk"];

    private static void AddUrlFindings(List<Finding> f, ProgramActivity prog)
    {
        var real = prog.Urls.Values.Where(u => !u.IsCertInfrastructure).ToList();
        if (real.Count == 0) return;

        // Alan adı yok, doğrudan IP'ye istek: meşru yazılım nadiren böyle yapar (ClickFix sunucusu da böyleydi).
        var ipHits = real.Where(u => IPAddress.TryParse(u.Host, out _)).OrderByDescending(u => u.LastUtc).ToList();
        if (ipHits.Count > 0)
        {
            var script = ScriptHosts.Contains(prog.Name);
            f.Add(new Finding(script ? Severity.Uyari : Severity.Dikkat,
                $"{prog.Name} alan adı olmadan doğrudan IP adresine istek yaptı ({ipHits.Count} adres)",
                string.Join("; ", ipHits.Take(3).Select(u => u.Display)) + (script ? ". Bir komut yorumlayıcının doğrudan IP'ye gitmesi, kopyala-yapıştır saldırılarında tipiktir." : ". Tanımadığınız bir adres/programsa araştırın."),
                prog.Image, ipHits[0].LastUtc));
        }

        // Komut yorumlayıcı/indirici programlar internetten bir şey çekti.
        if (ScriptHosts.Contains(prog.Name))
        {
            var others = real.Where(u => !IPAddress.TryParse(u.Host, out _)).OrderByDescending(u => u.LastUtc).ToList();
            if (others.Count > 0)
                f.Add(new Finding(Severity.Dikkat, $"{prog.Name} internetten adres istedi ({others.Count} adres)",
                    string.Join("; ", others.Take(3).Select(u => u.Display)) + ". Komut yorumlayıcıların ağa çıkması her zaman şüpheli değildir (betikler, güncellemeler) ama bilerek yaptığınız bir şey değilse inceleyin.",
                    prog.Image, others[0].LastUtc));
        }

        // Çalıştırılabilir/komut dosyası adresleri.
        var execs = real.Where(u => ExecutableExtensions.Any(x => u.Path.EndsWith(x, StringComparison.OrdinalIgnoreCase))).ToList();
        if (execs.Count > 0)
        {
            var clear = execs.Any(u => u.Scheme == "http");
            f.Add(new Finding(clear ? Severity.Dikkat : Severity.Bilgi,
                $"{prog.Name} {execs.Count} çalıştırılabilir/komut dosyası adresine istek yaptı" + (clear ? " (şifresiz HTTP)" : ""),
                string.Join("; ", execs.Take(3).Select(u => u.Display)) + (clear ? ". Şifresiz HTTP ile indirilen program/komut dosyaları yolda değiştirilebilir." : ". Güncelleme/yükleyici olabilir."),
                prog.Image, execs.Max(u => u.LastUtc)));
        }
    }

    /// <summary>Adres yerel mi (loopback, özel ağ, link-local, çok noktaya yayın)? Bunlar "internete gönderilen" sayılmaz.</summary>
    public static bool IsLocalAddress(string address)
    {
        if (!IPAddress.TryParse(address, out var ip)) return false;
        if (IPAddress.IsLoopback(ip)) return true;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var b = ip.GetAddressBytes();
            return b[0] == 10 || b[0] == 127 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168)
                || (b[0] == 169 && b[1] == 254) || b[0] >= 224 || b[0] == 0;
        }
        var b6 = ip.GetAddressBytes();
        return ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || (b6[0] & 0xFE) == 0xFC || b6[0] == 0xFF;
    }

    /// <summary>Süreyi okunur yazar ("2 sa 5 dk", "45 sn").</summary>
    public static string Dur(TimeSpan t) =>
        t.TotalSeconds < 90 ? $"{(int)t.TotalSeconds} sn"
        : t.TotalMinutes < 90 ? $"{(int)Math.Round(t.TotalMinutes)} dk"
        : t.TotalHours < 48 ? $"{(int)t.TotalHours} sa {t.Minutes} dk"
        : $"{(int)t.TotalDays} gün {t.Hours} sa";

    private static string ExtraBytes(long b) => EventSummary.Bytes(b);

    private static string Acc(string cap) => cap switch { "kamera" => "kamerayı", "mikrofon" => "mikrofonu", "konum" => "konumu", _ => cap };

    /// <summary>Exe, Windows Mağaza (MSIX) paketinden mi? Bu paketlerin imzası exe'de değil pakettedir.</summary>
    public static bool IsPackagedAppPath(string path) =>
        path.Contains(@"\WindowsApps", StringComparison.OrdinalIgnoreCase);

    /// <summary>İmza durumunu düz Türkçe cümle parçası yapar.</summary>
    public static string SigText(ImageSignature s, string? path = null) => s.Status switch
    {
        SignatureStatus.Unsigned when path is not null && IsPackagedAppPath(path) => "Mağaza paketi (imza exe'de değil pakette taşınır)",
        SignatureStatus.Valid => $"{s.Signer ?? "?"} imzalı",
        SignatureStatus.Unsigned => "imzasız",
        SignatureStatus.Tampered => "imzası bozuk (dosya değiştirilmiş)",
        SignatureStatus.Untrusted => "güvenilmeyen sertifikayla imzalı",
        SignatureStatus.Expired => "süresi dolmuş sertifikayla imzalı",
        SignatureStatus.Missing => "dosyası bulunamadı",
        _ => "imzası doğrulanamadı"
    };

    private static string? Str(JsonElement p, string name) =>
        p.ValueKind == JsonValueKind.Object && p.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static long Long(JsonElement p, string name) =>
        p.ValueKind == JsonValueKind.Object && p.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) ? n : 0;

    private static DateTime? Time(JsonElement p, string name) =>
        p.ValueKind == JsonValueKind.Object && p.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String
        && DateTime.TryParse(v.GetString(), CultureInfo.InvariantCulture, DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var d)
            ? DateTime.SpecifyKind(d, DateTimeKind.Utc) : null;
}
