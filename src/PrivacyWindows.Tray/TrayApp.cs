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
        menu.Items.Add("Defteri doğrula", null, (_, _) => { ShowPanel(); _form?.RunVerify(); });
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Tepsiden çık (izleme sürer)", null, (_, _) => ExitThread());

        _icon = new NotifyIcon { Icon = _ok, Text = "PrivacyWindows", ContextMenuStrip = menu, Visible = true };
        _icon.MouseClick += (_, e) => { if (e.Button == MouseButtons.Left) ShowPanel(); };
        _icon.BalloonTipClicked += (_, _) => ShowPanel();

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
                    foreach (var e in _reader.ReadAfter(_lastSeenId, 200).Where(e => EventSummary.IsAlert(e) || e.Kind.StartsWith("archive.", StringComparison.Ordinal)))
                        Notify(e);
                    _lastSeenId = l.Id;
                }
            }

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

    private void Notify(EvidenceEvent e)
    {
        var icon = e.Kind is "service.stop" or "service.uninstall" or "archive.error" ? ToolTipIcon.Warning : ToolTipIcon.Info;
        Balloon(EventSummary.CategoryOf(e.Kind), EventSummary.Describe(e), icon);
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
