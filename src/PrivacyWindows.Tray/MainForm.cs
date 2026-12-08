using PrivacyWindows.Core.Analysis;
using PrivacyWindows.Core.Evidence;
using PrivacyWindows.Core.Signatures;

namespace PrivacyWindows.Tray;

/// <summary>
/// Panel penceresi: üstte dönem seçici + defter doğrulama, altında sekmeler
/// (Genel Bakış · Programlar · Olaylar · Rapor). Defteri yalnızca salt-okur açar; kapatınca tepsiye gizlenir.
/// Analiz arka plan iş parçacığında yapılır; arayüz donmaz.
/// </summary>
internal sealed class MainForm : Form
{
    private static readonly (string Name, TimeSpan Span)[] Periods =
    [
        ("Son 1 saat", TimeSpan.FromHours(1)),
        ("Son 24 saat", TimeSpan.FromHours(24)),
        ("Son 7 gün", TimeSpan.FromDays(7)),
    ];

    /// <summary>Analiz için okunan kayıt türleri (kalp atışı dahil; ham olay yığını değil).</summary>
    private static readonly string[] AnalysisKinds =
        ["net.flow", "net.url", "dns.query", "process.start", "privacy.access.start", "privacy.access.stop", "alert.*", "service.*", "session.*", "persistence.*"];

    private readonly string _dbPath;
    private readonly ComboBox _period = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 130 };
    private readonly Button _refresh = new() { Text = "Yenile", AutoSize = true };
    private readonly Button _verify = new() { Text = "Defteri doğrula", AutoSize = true };
    private readonly Button _archive = new() { Text = "Geçmişi arşivle…", AutoSize = true };
    private readonly Button _settings = new() { Text = "Ayarlar…", AutoSize = true };
    private readonly Button _help = new() { Text = "Yardım", AutoSize = true };
    private readonly Label _status = new() { AutoSize = true, ForeColor = Ui.Gray, Margin = new Padding(12, 8, 0, 0) };
    private readonly TabControl _tabs = new() { Dock = DockStyle.Fill };
    private readonly OverviewPage _overview = new() { Dock = DockStyle.Fill };
    private readonly ProgramsPage _programs = new() { Dock = DockStyle.Fill };
    private readonly EventsPage _events;
    private readonly TimelinePage _timeline = new() { Dock = DockStyle.Fill };
    private readonly InventoryPage _inventory = new() { Dock = DockStyle.Fill };
    private readonly ReportPage _report = new() { Dock = DockStyle.Fill };
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 30_000 };
    private IReadOnlyDictionary<string, ImageSignature>? _sigs;
    private bool _loading, _verifying;
    private bool? _chainOk;
    private DateTime? _chainAt;
    private ActivityReport? _last;

    /// <summary>Paneli açar.</summary>
    /// <param name="dbPath">evidence.db yolu.</param>
    public MainForm(string dbPath)
    {
        _dbPath = dbPath;
        _events = new EventsPage(dbPath) { Dock = DockStyle.Fill, Signatures = () => _sigs };

        Text = "PrivacyWindows — gizlilik paneli";
        var wa = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1280, 800);
        Size = new Size(Math.Min(1180, wa.Width - 20), Math.Min(780, wa.Height - 20));
        StartPosition = FormStartPosition.CenterScreen;
        Icon = Icons.Shield(Ui.Green);

        foreach (var (n, _) in Periods) _period.Items.Add(n);
        _period.SelectedIndex = 1;

        var top = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6), WrapContents = false };
        top.Controls.AddRange([new Label { Text = "Dönem:", AutoSize = true, Margin = new Padding(0, 8, 4, 0) }, _period, _refresh, _verify, _archive, _settings, _help, _status]);

        void AddTab(string name, Control c) { var t = new TabPage(name) { Padding = new Padding(0) }; t.Controls.Add(c); _tabs.TabPages.Add(t); }
        AddTab("Genel Bakış", _overview);
        AddTab("Programlar", _programs);
        AddTab("Olaylar (log)", _events);
        AddTab("Zaman çizelgesi", _timeline);
        AddTab("Envanter", _inventory);
        AddTab("Rapor", _report);
        Controls.Add(_tabs);
        Controls.Add(top);

        _period.SelectedIndexChanged += async (_, _) => await RefreshAnalysis();
        _refresh.Click += async (_, _) => await RefreshAnalysis();
        _verify.Click += (_, _) => RunVerify();
        _archive.Click += (_, _) => { using var d = new RetentionDialog(_dbPath); d.ShowDialog(this); };
        _help.Click += (_, _) => { using var h = new HelpDialog(_dbPath); h.ShowDialog(this); };
        _settings.Click += async (_, _) =>
        {
            using var d = new SettingsDialog(Program.Settings);
            if (d.ShowDialog(this) == DialogResult.OK) await RefreshAnalysis();
        };
        _programs.TrustChanged += async () => await RefreshAnalysis();
        _overview.VerifyRequested += RunVerify;
        _overview.ProgramRequested += image => { _programs.Select(image); _tabs.SelectedIndex = 1; };
        _timer.Tick += async (_, _) => { if (Visible) await RefreshAnalysis(); };
        FormClosing += (_, e) =>
        {
            // Kapatma = tepsiye gizle (uygulama sürer). Gerçek çıkış tepsi menüsünden.
            if (e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; Hide(); }
        };
        VisibleChanged += async (_, _) =>
        {
            if (Visible) { _timer.Start(); await RefreshAnalysis(); } else _timer.Stop();
        };
        Shown += async (_, _) => await RefreshAnalysis();
    }

    /// <summary>Programlar sekmesine geçip verilen programı seçer.</summary>
    public void ShowProgram(string image) { _programs.Select(image); _tabs.SelectedIndex = 1; }

    private (string Name, TimeSpan Span) Period => Periods[Math.Max(0, _period.SelectedIndex)];

    /// <summary>Seçili dönemin analizini arka planda yapar ve sekmeleri günceller.</summary>
    public async Task RefreshAnalysis()
    {
        if (_loading || IsDisposed) return;
        _loading = true;
        _refresh.Enabled = false;
        _status.Text = "Analiz ediliyor…";
        var (name, span) = Period;
        try
        {
            var path = _dbPath;
            var opts = Program.Settings.ToAnalysisOptions();
            var sw = System.Diagnostics.Stopwatch.StartNew();
            var (report, sigs) = await Task.Run(() =>
            {
                var to = DateTime.UtcNow;
                var from = to - span;
                using var r = new EvidenceReader(path);
                var sigs = r.LatestSignatures();
                var events = r.ReadSince(from, AnalysisKinds);
                return (ActivityAnalyzer.Analyze(events, sigs, from, to, opts, r.ReadAllSignatureEvents(), r.ProcessStartHours(from.AddDays(-14), from)), sigs);
            });
            _sigs = sigs;
            _last = report;
            _overview.Show(report, _chainOk, _chainAt);
            _programs.Show(report);
            _timeline.Show(report, opts);
            _report.Show(report, name, _chainOk);
            _status.Text = $"{report.Records:N0} kayıt analiz edildi ({sw.ElapsedMilliseconds} ms) · son güncelleme {DateTime.Now:HH:mm:ss}";
        }
        catch (Exception ex) { _status.Text = "Analiz yapılamadı: " + ex.Message; }
        finally { _loading = false; _refresh.Enabled = true; }
    }

    /// <summary>Hash zincirini arka planda doğrular ve sonucu gösterir (büyük defterde birkaç saniye sürebilir).</summary>
    public async void RunVerify()
    {
        if (_verifying) return;
        _verifying = true;
        _verify.Enabled = false;
        var old = _verify.Text;
        _verify.Text = "Doğrulanıyor…";
        try
        {
            var path = _dbPath;
            // Ayrı salt-okur bağlantı: arayüz iş parçacığı donmasın.
            var (bad, count, archiveIssues, archiveCount) = await Task.Run(() =>
            {
                using var r = new EvidenceReader(path);
                var checks = ArchiveVerifier.Verify(path, RetentionPolicy.ArchiveDir(Path.GetDirectoryName(path)!));
                return (r.Verify(), r.Count(), checks.Where(c => !c.Ok).ToList(), checks.Count);
            });
            _chainOk = bad is null && archiveIssues.Count == 0;
            _chainAt = DateTime.UtcNow;
            if (_last is not null) { _overview.Show(_last, _chainOk, _chainAt); _report.Show(_last, Period.Name, _chainOk); }
            var archiveText = archiveCount == 0 ? "" : archiveIssues.Count == 0 ? $"\n{archiveCount} arşiv dosyası da sağlam (SHA-256 ve zincir)." : "";
            if (bad is null && archiveIssues.Count > 0)
                MessageBox.Show(this, "Ana zincir sağlam ama ARŞİV SORUNU var:\n\n" + string.Join("\n", archiveIssues.Select(a => $"• {a.File}: {a.Message}")),
                    "Arşiv doğrulaması BAŞARISIZ", MessageBoxButtons.OK, MessageBoxIcon.Error);
            else if (bad is null)
                MessageBox.Show(this, $"Zincir SAĞLAM.\n{count:N0} kaydın hepsi bir öncekine bağlı, değiştirilmiş ya da silinmiş kayıt yok." + archiveText,
                    "Defter doğrulandı", MessageBoxButtons.OK, MessageBoxIcon.Information);
            else
                MessageBox.Show(this, $"ZİNCİR BOZUK! İlk bozuk kayıt: id {bad}.\nBu kayıt değiştirilmiş, araya kayıt eklenmiş ya da silinmiş olabilir. Defter dosyasını kopyalayıp saklayın.",
                    "Defter doğrulaması BAŞARISIZ", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "Doğrulama yapılamadı: " + ex.Message, "Hata", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            _verifying = false;
            _verify.Text = old;
            _verify.Enabled = true;
        }
    }

    /// <summary>Uyarılar/olaylar sekmesini öne getirir (balona tıklanınca).</summary>
    public void ShowEvents() => _tabs.SelectedIndex = 2;

    /// <inheritdoc />
    protected override void Dispose(bool disposing)
    {
        if (disposing) { _timer.Dispose(); _events.Dispose(); }
        base.Dispose(disposing);
    }
}
