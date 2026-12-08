using System.Globalization;
using System.Net;
using System.Text.Json;
using PrivacyWindows.Core.Persistence;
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
        IReadOnlyDictionary<string, ImageSignature> signatures, DateTime fromUtc, DateTime toUtc,
        AnalysisOptions? options = null, IEnumerable<EvidenceEvent>? signatureHistory = null, IReadOnlyDictionary<string, int[]>? baselineHours = null)
    {
        var opts = options ?? new AnalysisOptions();
        var report = new ActivityReport { FromUtc = fromUtc, ToUtc = toUtc };
        var lockedFrom = new List<(DateTime From, DateTime To)>();
        DateTime? lockStart = null;
        var screenLocked = false;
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
        var persistence = new List<EvidenceEvent>();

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
                    if (screenLocked) prog.LockedBytesOut += bout;
                    var domain = Str(p, "domain");
                    var name = domain ?? remote;
                    if (!prog.Domains.TryGetValue(name, out var use))
                        prog.Domains[name] = use = new DomainUse { Name = name, IsDomain = domain is not null, Tracker = TrackerList.Classify(domain) };
                    use.BytesOut += bout;
                    use.BytesIn += bin;
                    if (use.Remote is null)
                    {
                        use.Remote = remote;
                        use.Country = opts.Geo?.Lookup(remote);
                    }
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
                case "persistence.added":
                case "persistence.changed":
                case "persistence.removed":
                    persistence.Add(e);
                    break;
                case "session.lock":
                    lockStart ??= when;
                    screenLocked = true;
                    break;
                case "session.unlock":
                    screenLocked = false;
                    if (lockStart is { } ls) { lockedFrom.Add((ls, when)); lockStart = null; }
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

        if (lockStart is { } openLock) lockedFrom.Add((openLock, DateTime.MaxValue)); // hâlâ kilitli
        report.LockedIntervals.AddRange(lockedFrom);
        report.Access.AddRange(open.Values); // henüz kapanmamış (sürüyor)
        report.Access.Sort((a, b) => b.StartUtc.CompareTo(a.StartUtc));
        foreach (var s in report.Access) Prog(s.App).Access.Add(s);

        foreach (var (path, prog) in report.Programs)
            if (signatures.TryGetValue(path, out var sig)) prog.Signature = sig;

        ComputeHealth(report, serviceTimes);
        if (signatureHistory is not null) report.Findings.AddRange(SignatureChanges(signatureHistory, fromUtc, toUtc));
        if (baselineHours is not null) AddBehaviorFindings(report, baselineHours);
        AddPersistenceFindings(report, persistence);
        BuildFindings(report, chainAlerts, opts, lockedFrom);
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

    /// <summary>
    /// Aynı exe yolunun art arda iki imza kaydını karşılaştırır; dönem içinde olan değişimleri bulgu yapar:
    /// imza sahibi değişti (uyarı), geçerli imza kayboldu/bozuldu (uyarı), imzasız dosya değişti (dikkat),
    /// aynı imzacıyla güncellendi (bilgi, puan getirmez).
    /// </summary>
    public static List<Finding> SignatureChanges(IEnumerable<EvidenceEvent> history, DateTime fromUtc, DateTime toUtc)
    {
        var result = new List<Finding>();
        foreach (var g in history.GroupBy(e => e.Source, StringComparer.OrdinalIgnoreCase))
        {
            ImageSignature? prev = null;
            foreach (var e in g.OrderBy(e => e.Id))
            {
                var cur = ImageSignature.FromPayload(e.Payload);
                if (cur is null || cur.Status == SignatureStatus.Missing) continue;
                var when = new DateTime(e.TimestampUtcTicks, DateTimeKind.Utc);
                if (prev is not null && when >= fromUtc && when <= toUtc && prev.Sha256 is not null && cur.Sha256 is not null && prev.Sha256 != cur.Sha256)
                {
                    var name = EventSummary.ShortName(g.Key);
                    if (OwnExecutables.Contains(name))
                        result.Add(new Finding(Severity.Bilgi, $"{name} güncellendi (PrivacyWindows'un kendi dosyası)",
                            "PrivacyWindows kendi sürüm güncellemesinde bu dosyayı değiştirir; beklenen bir durumdur.", g.Key, when));
                    else if (prev.Signer is { } ps && cur.Signer is { } cs && !string.Equals(ps, cs, StringComparison.OrdinalIgnoreCase))
                        result.Add(new Finding(Severity.Uyari, $"{name}: imza sahibi DEĞİŞTİ",
                            $"Dosya güncellendi ve imzalayan {ps} iken {cs} oldu. Meşru devir/yeniden markalama olabilir ama ele geçirilmiş bir güncelleme ya da sahte kopya da olabilir; yayımcıyı doğrulayın.",
                            g.Key, when));
                    else if (prev.Status == SignatureStatus.Valid && cur.Status != SignatureStatus.Valid)
                        result.Add(new Finding(Severity.Uyari, $"{name}: güncellemeden sonra imzası GEÇERSİZ",
                            $"Önceki sürüm geçerli imzalıydı ({prev.Signer}); yeni sürümün imza durumu: {SigText(cur)}. Güncelleme sürecinde bozulma ya da kurcalama belirtisi olabilir.",
                            g.Key, when));
                    else if (prev.Status != SignatureStatus.Valid && cur.Status != SignatureStatus.Valid && !IsPackagedAppPath(g.Key))
                        result.Add(new Finding(Severity.Dikkat, $"{name}: imzasız dosya değişti",
                            "İmzasız bir programın dosyası değişti. Yayımcı doğrulanamadığı için değişikliğin güvenilir bir güncelleme olduğu söylenemez.",
                            g.Key, when));
                    else
                        result.Add(new Finding(Severity.Bilgi, $"{name} güncellendi (aynı imzacı)",
                            $"Dosya değişti; imzalayan aynı: {cur.Signer ?? "?"}. Normal bir güncelleme olması en olası durumdur.", g.Key, when));
                }
                prev = cur;
            }
        }
        return result;
    }

    private static void BuildFindings(ActivityReport report, List<EvidenceEvent> chainAlerts, AnalysisOptions opts, List<(DateTime From, DateTime To)> lockedFrom)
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
                var sev = badSig ? (PrivacyWindows.Core.Capability.CapabilityCatalog.IsSensitive(g.Key) ? Severity.Uyari : Severity.Dikkat) : Severity.Bilgi;
                f.Add(new Finding(sev,
                    $"{prog.Name} {Acc(cap)} kullandı ({g.Count()} kez, toplam {Dur(total)})",
                    badSig
                        ? $"Bu program {SigText(prog.Signature!)}. İmzasız/doğrulanamayan bir programın {cap} kullanması risklidir; tanımıyorsanız kaldırmayı düşünün."
                        : $"Son kullanım: {g.Max(a => a.StartUtc).ToLocalTime():dd.MM HH:mm}. Bu programı bilerek kullanıyorsanız sorun yok.",
                    prog.Image, g.Max(a => a.StartUtc)));
            }

            // Gece kuralı: kamera/mikrofon/konum gece saatlerinde kullanıldı.
            foreach (var g in prog.Access.Where(a => PrivacyWindows.Core.Capability.CapabilityCatalog.IsSensitive(a.Capability) && opts.IsNight(a.StartUtc)).GroupBy(a => a.Capability))
            {
                var cap = g.First().CapabilityName;
                var times = string.Join(", ", g.OrderBy(a => a.StartUtc).Take(4).Select(a => TimeZoneInfo.ConvertTimeFromUtc(a.StartUtc, opts.Zone).ToString("dd.MM HH:mm")));
                f.Add(new Finding(badSig ? Severity.Uyari : Severity.Dikkat,
                    $"{prog.Name} gece saatlerinde ({opts.NightStartHour:00}:00–{opts.NightEndHour:00}:00) {Acc(cap)} kullandı ({g.Count()} kez)",
                    $"Zamanlar: {times}{(g.Count() > 4 ? ", …" : "")}. Gece uyurken ya da bilgisayar başında değilken kamera/mikrofon/konum kullanımı beklenmez; kendiniz yaptıysanız sorun yok.",
                    prog.Image, g.Max(a => a.StartUtc)));
            }

            // Kilitli oturum kuralı: ekran kilitliyken (kullanıcı başında değilken) erişim başladı.
            if (opts.LockedRuleEnabled)
                foreach (var g in prog.Access.Where(a => PrivacyWindows.Core.Capability.CapabilityCatalog.IsSensitive(a.Capability) && lockedFrom.Any(l => a.StartUtc >= l.From && a.StartUtc <= l.To)).GroupBy(a => a.Capability))
                {
                    var cap = g.First().CapabilityName;
                    f.Add(new Finding(Severity.Uyari,
                        $"{prog.Name} ekran KİLİTLİYKEN {Acc(cap)} kullandı ({g.Count()} kez)",
                        $"Son: {TimeZoneInfo.ConvertTimeFromUtc(g.Max(a => a.StartUtc), opts.Zone):dd.MM HH:mm}. Oturum kilitliyken siz bilgisayar başında değilsiniz; toplantı/kayıt gibi bilerek başlattığınız bir iş değilse bu ciddi bir belirtidir.",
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

            // Ülke kuralı: izlenen ülkelerdeki sunuculara bağlantı.
            if (opts.WatchCountries.Count > 0)
            {
                var watched = prog.Domains.Values.Where(d => d.Country is { } c && opts.WatchCountries.Contains(c)).ToList();
                if (watched.Count > 0)
                    f.Add(new Finding(Severity.Dikkat,
                        $"{prog.Name} izlediğiniz ülkelerdeki sunuculara bağlandı: {string.Join(", ", watched.Select(d => d.Country!).Distinct().Select(Network.GeoIpDatabase.CountryName))}",
                        string.Join("; ", watched.OrderByDescending(d => d.BytesOut).Take(4).Select(d => $"{d.Name} ({Network.GeoIpDatabase.CountryName(d.Country!)}, ↑{ExtraBytes(d.BytesOut)} ↓{ExtraBytes(d.BytesIn)})"))
                        + ". Sunucunun ülkesi IP adresinden tahmin edilir; CDN/VPN kullanan hizmetlerde yanıltıcı olabilir.",
                        prog.Image, null));
            }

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

        AddCrossProgramFindings(report);
        AddLockedTrafficFindings(report);

        ApplyTrust(report, opts);

        foreach (var prog in report.Programs.Values)
        {
            var sig = prog.Signature?.Status;
            var issue = !OwnExecutables.Contains(prog.Name) && !(IsPackagedAppPath(prog.Image) && sig is SignatureStatus.Unsigned)
                && sig is SignatureStatus.Unsigned or SignatureStatus.Tampered or SignatureStatus.Untrusted;
            prog.Risk = RiskScorer.Score(prog, f.Where(x => string.Equals(x.Program, prog.Image, StringComparison.OrdinalIgnoreCase)), issue);
        }

        f.Sort((a, b) =>
        {
            var c = b.Severity.CompareTo(a.Severity);
            return c != 0 ? c : Nullable.Compare(b.TimeUtc, a.TimeUtc);
        });
    }

    /// <summary>
    /// Kalıcılık bulguları: yeni/değişen başlangıç girdisi, zamanlanmış görev ya da otomatik servis. Hedef kullanıcının yazabildiği
    /// bir konumdaysa ya da komut yorumlayıcıysa Uyarı (zararlıların tipik tutunma yolu); aksi halde Dikkat (yeni program kurduysanız normal);
    /// Windows'un kendi görevleri (System32 hedefli) ve silinen girdiler Bilgi'dir.
    /// </summary>
    private static void AddPersistenceFindings(ActivityReport report, List<EvidenceEvent> events)
    {
        foreach (var e in events)
        {
            try
            {
                var p = JsonDocument.Parse(e.Payload).RootElement;
                var type = Str(p, "type") ?? "?";
                var name = Str(p, "name") ?? e.Source;
                var target = Str(p, "target") ?? "";
                var when = new DateTime(e.TimestampUtcTicks, DateTimeKind.Utc);
                var typeText = type switch { "run" => "başlangıç girdisi (Run)", "startup" => "Başlangıç klasörü öğesi", "task" => "zamanlanmış görev", "service" => "otomatik başlayan servis/sürücü", _ => type };
                var exe = ExtractExe(target);
                if (e.Kind == "persistence.removed")
                {
                    report.Findings.Add(new Finding(Severity.Bilgi, $"Silindi: {typeText} — {ShortKey(name)}", $"Hedef: {target}", exe, when));
                    continue;
                }
                var verb = e.Kind == "persistence.changed" ? "DEĞİŞTİ" : "eklendi";
                var risky = PersistenceDiff.IsUserWritableLocation(target) || PersistenceDiff.IsScriptHost(target);
                var windowsOwn = type is "task" or "service" && target.Contains(@"\System32", StringComparison.OrdinalIgnoreCase) && !risky
                    || type == "task" && name.StartsWith(@"Microsoft\Windows\", StringComparison.OrdinalIgnoreCase) && !risky;
                var sev = risky ? Severity.Uyari : windowsOwn ? Severity.Bilgi : Severity.Dikkat;
                var detail = $"Hedef: {target}." + (Str(p, "previousTarget") is { } prev ? $" Önceki hedef: {prev}." : "")
                    + (risky ? " Hedef geçici/kullanıcı klasöründe ya da bir komut yorumlayıcı — zararlılar bilgisayar açıldığında kendiliğinden çalışmak için bu yolu kullanır; kendiniz kurmadıysanız araştırın."
                        : windowsOwn ? " Windows'un kendi bileşenlerinden biri olması olasıdır (güncelleme sonrası görülebilir)."
                        : " Yeni bir program kurduysanız normaldir; kurmadıysanız hangi programın eklediğini araştırın.");
                report.Findings.Add(new Finding(sev, $"Kalıcılık: {typeText} {verb} — {ShortKey(name)}", detail, exe, when));
            }
            catch (JsonException) { }
        }
    }

    private static string ShortKey(string name) => name.Length > 70 ? "…" + name[^69..] : name;

    /// <summary>Komut satırından çalıştırılan exe yolunu çıkarmaya çalışır (tırnaklı ya da .exe'ye kadar); bulunamazsa null.</summary>
    public static string? ExtractExe(string command)
    {
        var c = command.Trim();
        if (c.StartsWith('"')) { var end = c.IndexOf('"', 1); return end > 1 ? Environment.ExpandEnvironmentVariables(c[1..end]) : null; }
        var i = c.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        return i > 0 ? Environment.ExpandEnvironmentVariables(c[..(i + 4)]) : null;
    }

    /// <summary>
    /// "Güvenilir" programlar: bulguları Bilgi'ye indirir ("(güvenilir)" ön ekiyle) ki sürekli uyarı çıkmasın; arka plan etkinliği
    /// yine ham olarak deftere kaydedilir ve program kartında görünür. İstisna: imza sahibi değişimi, imzanın bozulması ve imzadan sonra
    /// değiştirilmiş dosya — güven verilen programın ele geçirilmesi tam da bunlarla anlaşılır, bu yüzden uyarı olarak kalır.
    /// </summary>
    private static void ApplyTrust(ActivityReport report, AnalysisOptions opts)
    {
        if (opts.TrustedPrograms.Count == 0) return;
        foreach (var p in report.Programs.Values) p.Trusted = opts.TrustedPrograms.Contains(p.Image);
        var f = report.Findings;
        for (var i = 0; i < f.Count; i++)
        {
            var x = f[i];
            if (x.Program is null || x.Severity == Severity.Bilgi || !opts.TrustedPrograms.Contains(x.Program)) continue;
            if (x.Title.Contains("DEĞİŞTİ", StringComparison.Ordinal) || x.Title.Contains("GEÇERSİZ", StringComparison.Ordinal)) continue;
            f[i] = x with { Severity = Severity.Bilgi, Title = "(güvenilir) " + x.Title };
        }
    }

    /// <summary>Davranış profili için programın geçmişte en az bu kadar başlatması olmalı (az veriyle yargı verilmez).</summary>
    public const int BaselineMinStarts = 20;
    /// <summary>Erişim saati ve komşu iki saatin geçmiş payı bu orandan azsa "olağandışı saat" sayılır.</summary>
    public const double UnusualHourShare = 0.03;

    /// <summary>
    /// Davranış profili: bir programın geçmişte hangi saatlerde çalıştığı (UTC saat sayaçları) ile bu dönemdeki
    /// kamera/mikrofon/konum erişim saati karşılaştırılır. Program normalde o saatlerde (±1 saat) hiç çalışmıyorsa Dikkat.
    /// Yeterli geçmiş (<see cref="BaselineMinStarts"/> başlatma) yoksa yargı verilmez.
    /// </summary>
    private static void AddBehaviorFindings(ActivityReport report, IReadOnlyDictionary<string, int[]> baseline)
    {
        foreach (var prog in report.Programs.Values)
        {
            if (!baseline.TryGetValue(prog.Image, out var bins)) continue;
            var total = bins.Sum();
            if (total < BaselineMinStarts) continue;
            foreach (var g in prog.Access.Where(a => PrivacyWindows.Core.Capability.CapabilityCatalog.IsSensitive(a.Capability)).GroupBy(a => a.Capability))
            {
                var odd = g.Where(a =>
                {
                    var h = a.StartUtc.Hour;
                    var near = bins[(h + 23) % 24] + bins[h] + bins[(h + 1) % 24];
                    return near < total * UnusualHourShare;
                }).ToList();
                if (odd.Count == 0) continue;
                var cap = g.First().CapabilityName;
                report.Findings.Add(new Finding(Severity.Dikkat,
                    $"{prog.Name} normalde çalışmadığı saatte {Acc(cap)} kullandı ({odd.Count} kez)",
                    $"Bu programın son haftalardaki {total} çalıştırmasının neredeyse hiçbiri bu saatte olmamış; en son: {odd.Max(a => a.StartUtc).ToLocalTime():dd.MM HH:mm}. "
                    + "Alışılmış kullanım düzeninizin dışında kalan erişimler, programın siz farkında değilken çalıştığının işareti olabilir.",
                    prog.Image, odd.Max(a => a.StartUtc)));
            }
        }
    }

    /// <summary>Ekran kilitliyken gönderilen bu kadar bayttan fazlası "dikkat" sayılır.</summary>
    public const long LockedUploadAttention = 20L * 1024 * 1024;
    /// <summary>Ekran kilitliyken gönderilen bu kadar bayttan fazlası bilgi bulgusuna girer.</summary>
    public const long LockedUploadInfo = 512L * 1024;

    /// <summary>
    /// Faraday görünümü: kullanıcı başında değilken (ekran kilitli) hangi programlar internete veri gönderdi.
    /// Güncelleme/yedekleme/eşitleme gibi meşru işler de bunu yapar; bu yüzden tek tek program başına 20 MB üstü Dikkat,
    /// genel döküm Bilgi'dir. Kilit kaydı yoksa (servis eski sürümse) bulgu üretilmez.
    /// </summary>
    private static void AddLockedTrafficFindings(ActivityReport report)
    {
        var heavy = report.Programs.Values.Where(p => p.LockedBytesOut >= LockedUploadInfo).OrderByDescending(p => p.LockedBytesOut).ToList();
        if (heavy.Count == 0) return;
        foreach (var p in heavy.Where(p => p.LockedBytesOut >= LockedUploadAttention))
        {
            var top = string.Join(", ", p.Domains.Values.OrderByDescending(d => d.BytesOut).Take(3).Select(d => d.Name));
            report.Findings.Add(new Finding(Severity.Dikkat,
                $"{p.Name} ekran kilitliyken {ExtraBytes(p.LockedBytesOut)} veri gönderdi",
                $"Siz bilgisayar başında değilken gönderilen veri. En çok gittiği yerler: {top}. Yedekleme/eşitleme/güncelleme gibi bilinen bir işse normaldir; değilse inceleyin.",
                p.Image, null));
        }
        var total = heavy.Sum(p => p.LockedBytesOut);
        report.Findings.Add(new Finding(Severity.Bilgi,
            $"Ekran kilitliyken toplam {ExtraBytes(total)} veri gönderildi",
            "Kullanıcı başında değilken en çok gönderenler: " + string.Join(", ", heavy.Take(5).Select(p => $"{p.Name} ({ExtraBytes(p.LockedBytesOut)})")) + ".",
            null, null));
    }

    /// <summary>En az bu kadar farklı program aynı izleme sahibine konuşursa çapraz bulgu üretilir.</summary>
    public const int CrossProgramMin = 3;

    /// <summary>
    /// Çapraz uygulama analizi: birbirinden bağımsız programlar aynı şirkete ait izleme/reklam/analitik alan adlarıyla
    /// konuşuyorsa, o şirket sizin hakkınızda birçok kaynaktan veri toplayabilir; bunu tek bulguda gösterir.
    /// 5+ program ve reklam/analitik/sosyal izleme türünde alan adı = Dikkat; yalnızca telemetri ya da 3–4 program = Bilgi. Tek bir programa bağlı değildir (risk skoruna eklenmez).
    /// </summary>
    private static void AddCrossProgramFindings(ActivityReport report)
    {
        var groups = report.Programs.Values
            .Where(p => !p.Image.StartsWith("pid:", StringComparison.Ordinal))
            .SelectMany(p => p.TrackerDomains.Select(d => (Prog: p, Owner: d.Tracker!.Owner, Domain: d.Name))
                .Concat(p.TrackerDnsOnly.Select(n => (Prog: p, Owner: TrackerList.Classify(n)!.Owner, Domain: n))))
            .GroupBy(x => x.Owner, StringComparer.OrdinalIgnoreCase);
        foreach (var g in groups)
        {
            var progs = g.Select(x => x.Prog.Name).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
            if (progs.Count < CrossProgramMin) continue;
            var domains = g.Select(x => x.Domain).Distinct(StringComparer.OrdinalIgnoreCase).Take(4);
            var tracking = g.Any(x => TrackerList.Classify(x.Domain)?.Category is TrackerCategory.Reklam or TrackerCategory.Analitik or TrackerCategory.SosyalIzleme);
            report.Findings.Add(new Finding(progs.Count >= 5 && tracking ? Severity.Dikkat : Severity.Bilgi,
                $"{progs.Count} farklı program aynı şirketin izleme servislerine konuştu: {g.Key}",
                $"Programlar: {string.Join(", ", progs.Take(8))}{(progs.Count > 8 ? $", … (+{progs.Count - 8})" : "")}. "
                + $"Örnek alan adları: {string.Join(", ", domains)}. Aynı şirket birden çok programdan gelen kullanım bilgisini birleştirebilir; "
                + "bu programların hepsinin sizin için gerekli olup olmadığını gözden geçirin.",
                null, null));
        }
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

    private static string Acc(string cap) => cap switch { "kamera" => "kamerayı", "mikrofon" => "mikrofonu", "konum" => "konumu", _ => cap + " iznini" };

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
