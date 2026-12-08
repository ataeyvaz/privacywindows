using PrivacyWindows.Core.Analysis;
using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Tray;

/// <summary>
/// Tepsi simgesi: servisin sağlığını gösterir, yeni önemli olayları balonla bildirir, paneli açar.
/// İzleme bu uygulamada DEĞİL serviste yapılır; bu uygulama kapalıyken de kayıt sürer.
/// Defteri yalnızca <see cref="EvidenceReader"/> ile salt-okur açar.
/// </summary>
internal sealed class TrayApp : ApplicationContext
{
    /// <summary>Kalp atışı bu süreden eskiyse servis "sessiz" sayılır (heartbeat 1 dk'dadır).</summary>
    private static readonly TimeSpan HeartbeatTolerance = TimeSpan.FromMinutes(3);

    private readonly string _dbPath;
    private readonly NotifyIcon _icon;
    private readonly System.Windows.Forms.Timer _timer;
    private readonly RegisteredWaitHandle _showWait;
    // Arayüz iş parçacığına geri dönmek için gizli bir denetim (tutamacı bu iş parçacığında oluşur).
    // Not: SynchronizationContext.Current burada henüz WinForms bağlamı değildir; eskiden bu yüzden panel arka plan
    // iş parçacığında oluşturulup uygulama çöküyordu (WebBrowser tek iş parçacıklı model ister).
    private readonly Control _marshal = new();
    private readonly Icon _ok = Icons.Shield(Color.FromArgb(0x2E, 0x8B, 0x57));
    private readonly Icon _bad = Icons.Shield(Color.FromArgb(0xC6, 0x28, 0x28));
    private readonly ToolStripMenuItem _statusItem = new("Durum: denetleniyor…") { Enabled = false };
    private EvidenceReader? _reader;
    private MainForm? _form;
    private long _lastSeenId = -1;
    private bool _healthy = true;
    private DateTime _lastBalloonUtc = DateTime.MinValue;
    private bool _screenLocked;
    /// <summary>Son gösterilen erişim balonu (tıklanırsa karar penceresi açılır); başka balon gelince null.</summary>
    private (string App, string Capability, bool Packaged, DateTime WhenUtc)? _lastAccessBalloon;
    private bool _summaryRunning;

    /// <summary>Tepsi uygulamasını başlatır.</summary>
    /// <param name="dbPath">Servisin kanıt defteri yolu.</param>
    /// <param name="showEvent">İkinci açılışın "paneli göster" sinyali.</param>
    public TrayApp(string dbPath, EventWaitHandle showEvent, bool showPanelAtStart = false)
    {
        _dbPath = dbPath;

        var menu = new ContextMenuStrip();
        menu.Items.Add(_statusItem);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Paneli aç", null, (_, _) => ShowPanel());
        menu.Items.Add("Ayarlar…", null, (_, _) => ShowSettings());
        menu.Items.Add("Yardım", null, (_, _) => { using var h = new HelpDialog(_dbPath); h.ShowDialog(); });
        menu.Items.Add("Defteri doğrula", null, (_, _) => { ShowPanel(); _form?.RunVerify(); });
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Tepsiden çık (izleme sürer)", null, (_, _) => { Program.MarkDeliberateExit(); ExitThread(); });

        _icon = new NotifyIcon { Icon = _ok, Text = "PrivacyWindows", ContextMenuStrip = menu, Visible = true };
        _icon.MouseClick += (_, e) => { if (e.Button == MouseButtons.Left) ShowPanel(); };
        _icon.BalloonTipClicked += (_, _) =>
        {
            if (_lastAccessBalloon is { } a) ShowAccessDialog(a);
            else ShowPanel();
        };

        _ = _marshal.Handle; // tutamacı şimdi, arayüz iş parçacığında oluştur
        _showWait = ThreadPool.RegisterWaitForSingleObject(showEvent,
            (_, _) => { try { _marshal.BeginInvoke(ShowPanel); } catch (InvalidOperationException) { /* kapanıyor */ } },
            null, Timeout.Infinite, executeOnlyOnce: false);

        _timer = new System.Windows.Forms.Timer { Interval = 3000 };
        _timer.Tick += (_, _) => Poll();
        _timer.Start();
        Poll();
        if (showPanelAtStart) ShowPanel();
    }

    private void ShowAccessDialog((string App, string Capability, bool Packaged, DateTime WhenUtc) a)
    {
        _lastAccessBalloon = null;
        var d = new AccessDialog(a.App, a.Capability, a.Packaged, a.WhenUtc);
        d.OpenInPanel += app => { ShowPanel(); _form?.ShowProgram(app); };
        d.FormClosed += (_, _) => d.Dispose();
        d.Show();
        d.Activate();
    }

    private void ShowSettings()
    {
        using var d = new SettingsDialog(Program.Settings);
        d.ShowDialog();
    }

    private void ShowPanel()
    {
        try
        {
            if (_form is null || _form.IsDisposed)
                _form = new MainForm(_dbPath);
        }
        catch (Exception ex)
        {
            Program.LogError("Panel açılamadı", ex);
            Balloon("Panel açılamadı", ex.Message, ToolTipIcon.Warning);
            return;
        }
        _form.Show();
        if (_form.WindowState == FormWindowState.Minimized) _form.WindowState = FormWindowState.Normal;
        _form.Activate();
        _form.BringToFront();
    }

    /// <summary>Üç saniyede bir: yeni kayıtlara bak, servis sağlığını güncelle. Hafif: tek indeksli sorgu.</summary>
    private void Poll()
    {
        try
        {
            _reader ??= new EvidenceReader(_dbPath);

            var last = _reader.Last();
            var heartbeat = _reader.LastOfKind("service.heartbeat");
            var alive = heartbeat is { } hb && DateTime.UtcNow - hb < HeartbeatTolerance;
            var stoppedCleanly = _reader.ReadRecent(1, ["service."]) is [{ Kind: "service.stop" or "service.uninstall" }];

            if (last is { } l)
            {
                if (_lastSeenId < 0) _lastSeenId = l.Id; // açılışta eskileri bildirme
                else if (l.Id > _lastSeenId)
                {
                    var opts = Program.Settings.ToAnalysisOptions();
                    foreach (var e in _reader.ReadAfter(_lastSeenId, 200))
                    {
                        if (e.Kind == "session.lock") _screenLocked = true;
                        else if (e.Kind == "session.unlock") _screenLocked = false;
                        if (!(EventSummary.IsAlert(e) || e.Kind.StartsWith("archive.", StringComparison.Ordinal))) continue;
                        if (e.Kind.StartsWith("privacy.", StringComparison.Ordinal) && !IsSensitiveCapability(e)) continue; // dosya/kişi gibi sık yetenekler balon üretmez
                        var suspicious = e.Kind == "privacy.access.start"
                            && (_screenLocked || opts.IsNight(new DateTime(e.TimestampUtcTicks, DateTimeKind.Utc)));
                        var info = AccessInfo(e);
                        if (info is { } ai && Program.Settings.IsTrusted(ai.App)) continue; // güvenilir program: balon yok (kayıt yine tam)
                        if (Program.Settings.ShouldNotify(e.Kind, suspicious)) Notify(e, suspicious, info);
                    }
                    _lastSeenId = l.Id;
                }
            }

            MaybeDailySummary();
            SetHealth(alive,
                alive ? $"Çalışıyor — son kalp atışı {Ago(heartbeat!.Value)}"
                : stoppedCleanly ? "İzleme servisi DURDURULMUŞ"
                : heartbeat is null ? "Henüz kalp atışı yok"
                : $"SESSİZ — son kalp atışı {Ago(heartbeat.Value)}");
        }
        catch (Exception ex) when (ex is Microsoft.Data.Sqlite.SqliteException or IOException or FileNotFoundException)
        {
            _reader?.Dispose();
            _reader = null;
            SetHealth(false, "Kanıt defteri okunamıyor (servis kurulu mu?)");
        }
    }

    private void SetHealth(bool healthy, string text)
    {
        _statusItem.Text = "Durum: " + text;
        _icon.Text = "PrivacyWindows — " + (text.Length > 50 ? text[..50] : text);
        if (healthy == _healthy) return;
        _healthy = healthy;
        _icon.Icon = healthy ? _ok : _bad;
        if (!healthy) Balloon("İzleme kesintisi", text, ToolTipIcon.Warning);
        else Balloon("İzleme yeniden aktif", text, ToolTipIcon.Info);
    }

    /// <summary>privacy.access.start kaydından (program, yetenek, paketli mi, zaman) bilgisini çıkarır; başka tür/bozuksa null.</summary>
    private static (string App, string Capability, bool Packaged, DateTime WhenUtc)? AccessInfo(EvidenceEvent e)
    {
        if (e.Kind != "privacy.access.start") return null;
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(e.Payload);
            var r = doc.RootElement;
            var app = r.TryGetProperty("app", out var a) ? a.GetString() : null;
            var cap = r.TryGetProperty("capability", out var c) ? c.GetString() : null;
            if (app is null || cap is null) return null;
            var pk = r.TryGetProperty("packaged", out var p) && p.ValueKind == System.Text.Json.JsonValueKind.True;
            return (pk ? app : app.Replace('#', '\\'), cap, pk, new DateTime(e.TimestampUtcTicks, DateTimeKind.Utc));
        }
        catch (System.Text.Json.JsonException) { return null; }
    }

    private static bool IsSensitiveCapability(EvidenceEvent e)
    {
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(e.Payload);
            return doc.RootElement.TryGetProperty("capability", out var c) && c.GetString() is { } s
                && PrivacyWindows.Core.Capability.CapabilityCatalog.IsSensitive(s);
        }
        catch (System.Text.Json.JsonException) { return true; }
    }

    private void Notify(EvidenceEvent e, bool suspicious = false, (string App, string Capability, bool Packaged, DateTime WhenUtc)? access = null)
    {
        _lastAccessBalloon = access;
        var icon = suspicious || e.Kind is "service.stop" or "service.uninstall" or "archive.error" ? ToolTipIcon.Warning : ToolTipIcon.Info;
        var text = EventSummary.Describe(e) + (suspicious ? (_screenLocked ? "  — ekran KİLİTLİYKEN!" : "  — gece saatlerinde") : "");
        Balloon(EventSummary.CategoryOf(e.Kind), text + (access is null ? "" : "  — karar için tıklayın"), icon);
    }

    /// <summary>
    /// Günlük özet: ayarlanan saatten sonra, günde bir kez, son 24 saatin kısa özetini balonla gösterir.
    /// Analiz arka plan iş parçacığında yapılır (arayüzü dondurmaz).
    /// </summary>
    private void MaybeDailySummary()
    {
        var s = Program.Settings;
        var now = DateTime.Now;
        if (!s.DailySummaryEnabled || _summaryRunning || now.Hour < s.DailySummaryHour) return;
        var today = now.ToString("yyyy-MM-dd");
        if (s.LastSummaryDate == today) return;
        _summaryRunning = true;
        var path = _dbPath;
        var opts = s.ToAnalysisOptions();
        _ = Task.Run(() =>
        {
            try
            {
                var to = DateTime.UtcNow;
                var from = to.AddHours(-24);
                using var r = new EvidenceReader(path);
                var report = ActivityAnalyzer.Analyze(r.ReadSince(from, ["net.flow", "net.url", "dns.query", "process.start", "privacy.access.start", "privacy.access.stop", "alert.*", "service.*", "session.*", "persistence.*"]), r.LatestSignatures(), from, to, opts, r.ReadAllSignatureEvents(), r.ProcessStartHours(from.AddDays(-14), from));
                var (title, text) = DailySummary.Build(report);
                _marshal.BeginInvoke(() =>
                {
                    s.LastSummaryDate = today;
                    s.Save();
                    Balloon(title, text, report.Findings.Any(f => f.Severity == Severity.Uyari) ? ToolTipIcon.Warning : ToolTipIcon.Info);
                });
            }
            catch (Exception ex) { Program.LogError("Günlük özet", ex); }
            finally { _summaryRunning = false; }
        });
    }

    /// <summary>Balon bildirimi; seli önlemek için en fazla 2 sn'de bir.</summary>
    private void Balloon(string title, string text, ToolTipIcon icon)
    {
        if (DateTime.UtcNow - _lastBalloonUtc < TimeSpan.FromSeconds(2)) return;
        _lastBalloonUtc = DateTime.UtcNow;
        _icon.ShowBalloonTip(5000, title, text, icon);
    }

    private static string Ago(DateTime utc)
    {
        var d = DateTime.UtcNow - utc;
        return d.TotalSeconds < 90 ? $"{(int)d.TotalSeconds} sn önce"
            : d.TotalMinutes < 90 ? $"{(int)d.TotalMinutes} dk önce"
            : d.TotalHours < 48 ? $"{(int)d.TotalHours} sa önce"
            : $"{(int)d.TotalDays} gün önce";
    }

    /// <inheritdoc />
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _timer.Dispose();
            _showWait.Unregister(null);
            _icon.Visible = false;
            _icon.Dispose();
            _marshal.Dispose();
            _reader?.Dispose();
            _form?.Dispose();
            _ok.Dispose();
            _bad.Dispose();
        }
        base.Dispose(disposing);
    }
}
