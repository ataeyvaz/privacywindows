using PrivacyWindows.Core.Analysis;
using PrivacyWindows.Core.Capability;
using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Tray;

/// <summary>
/// Son 24 saatin zaman çizelgesi: her satır bir program, renkli çubuklar kamera/mikrofon/konum (ve diğer) kullanım oturumları.
/// Arka plan: gece saatleri mavimsi, kilitli ekran kırmızımsı, izleme kesintisi gri. Çubuğun üzerine gelince ayrıntı görünür.
/// </summary>
internal sealed class TimelinePage : UserControl
{
    private const int LabelWidth = 190, RowHeight = 26, AxisHeight = 26, RightPad = 12;
    private static readonly Dictionary<string, Color> Colors = new()
    {
        ["webcam"] = Color.FromArgb(0xC6, 0x28, 0x28),
        ["microphone"] = Color.FromArgb(0xE0, 0x7B, 0x00),
        ["location"] = Color.FromArgb(0x1F, 0x6F, 0xB5)
    };
    private static readonly Color OtherColor = Color.FromArgb(0x6A, 0x4C, 0x93);

    private readonly ToolTip _tip = new();
    private readonly List<(Rectangle Rect, string Text)> _hits = [];
    private ActivityReport? _report;
    private AnalysisOptions _opts = new();
    private List<string> _rows = [];
    private string? _lastTip;

    public TimelinePage()
    {
        DoubleBuffered = true;
        BackColor = Color.White;
        AutoScroll = true;
        MouseMove += (_, e) =>
        {
            var hit = _hits.LastOrDefault(h => h.Rect.Contains(e.Location));
            if (hit.Text != _lastTip) { _lastTip = hit.Text; _tip.SetToolTip(this, hit.Text); }
        };
    }

    /// <summary>Analiz sonucunu çizer (yalnızca son 24 saatlik kısım).</summary>
    public void Show(ActivityReport r, AnalysisOptions opts)
    {
        _report = r;
        _opts = opts;
        var from = r.ToUtc.AddHours(-24);
        _rows = r.Access.Where(a => (a.EndUtc ?? r.ToUtc) >= from).Select(a => ShortApp(a.App)).Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        AutoScrollMinSize = new Size(0, AxisHeight + 40 + (_rows.Count + 1) * RowHeight + 60);
        Invalidate();
    }

    private static string ShortApp(string app) => EventSummary.ShortName(app);

    /// <inheritdoc />
    protected override void OnPaint(PaintEventArgs e)
    {
        base.OnPaint(e);
        _hits.Clear();
        var g = e.Graphics;
        g.TranslateTransform(AutoScrollPosition.X, AutoScrollPosition.Y);
        if (_report is null) return;
        var r = _report;
        var to = r.ToUtc;
        var from = to.AddHours(-24);
        var left = LabelWidth;
        var width = Math.Max(200, ClientSize.Width - LabelWidth - RightPad - SystemInformation.VerticalScrollBarWidth);
        var top = 34;
        var height = (_rows.Count + 1) * RowHeight;
        int X(DateTime t) => left + (int)(Math.Clamp((t - from).TotalSeconds / 86400.0, 0, 1) * width);

        using var small = new Font("Segoe UI", 8.5f);
        using var bold = new Font("Segoe UI Semibold", 9f);
        using var grid = new Pen(Color.FromArgb(0xE3, 0xE3, 0xE3));
        using var nightBrush = new SolidBrush(Color.FromArgb(0x1A, 0x3A, 0x6E, 0xB0));
        using var lockBrush = new SolidBrush(Color.FromArgb(0x30, 0xC6, 0x28, 0x28));
        using var gapBrush = new SolidBrush(Color.FromArgb(0x55, 0x80, 0x80, 0x80));

        g.DrawString("Son 24 saat — çubuk = kamera/mikrofon/konum kullanımı. Mavi zemin: gece · kırmızı zemin: ekran kilitli · gri: izleme kesintisi",
            small, Brushes.Gray, left - LabelWidth + 6, 6);

        // Gece bantları (saat saat)
        for (var h = new DateTime(from.Year, from.Month, from.Day, from.Hour, 0, 0, DateTimeKind.Utc); h < to; h = h.AddHours(1))
            if (_opts.IsNight(h.AddMinutes(30)))
                g.FillRectangle(nightBrush, X(h < from ? from : h), top, Math.Max(1, X(h.AddHours(1)) - X(h < from ? from : h)), height);
        foreach (var (lf, lt) in r.LockedIntervals)
            if (lt >= from && lf <= to)
            {
                var rc = new Rectangle(X(lf), top, Math.Max(2, X(lt == DateTime.MaxValue ? to : lt) - X(lf)), height);
                g.FillRectangle(lockBrush, rc);
                _hits.Add((rc, $"Ekran kilitliydi: {lf.ToLocalTime():dd.MM HH:mm} – {(lt == DateTime.MaxValue ? "hâlâ kilitli" : lt.ToLocalTime().ToString("HH:mm"))}"));
            }

        // Saat çizgileri ve etiketleri (yerel saat, 2 saatte bir)
        var firstTick = from.ToLocalTime();
        firstTick = new DateTime(firstTick.Year, firstTick.Month, firstTick.Day, firstTick.Hour, 0, 0, DateTimeKind.Local).AddHours(1);
        for (var t = firstTick; t.ToUniversalTime() < to; t = t.AddHours(1))
        {
            var x = X(t.ToUniversalTime());
            g.DrawLine(grid, x, top, x, top + height);
            if (t.Hour % 2 == 0) g.DrawString(t.ToString("HH:mm"), small, Brushes.Gray, x - 14, top - 18);
        }

        // Satır 0: izleme sağlığı
        g.DrawString("İzleme (servis)", bold, Brushes.Black, 6, top + 4);
        foreach (var (gf, gt) in r.Health.Gaps)
        {
            if (gt < from) continue;
            var rc = new Rectangle(X(gf), top + 3, Math.Max(3, X(gt) - X(gf)), RowHeight - 8);
            g.FillRectangle(gapBrush, rc);
            _hits.Add((rc, $"İzleme kesintisi: {gf.ToLocalTime():dd.MM HH:mm} – {gt.ToLocalTime():HH:mm} ({ActivityAnalyzer.Dur(gt - gf)})"));
        }
        g.DrawLine(grid, 0, top + RowHeight, left + width, top + RowHeight);

        // Program satırları
        for (var i = 0; i < _rows.Count; i++)
        {
            var y = top + (i + 1) * RowHeight;
            g.DrawString(_rows[i], bold, Brushes.Black, 6, y + 4);
            g.DrawLine(grid, 0, y + RowHeight, left + width, y + RowHeight);
        }
        foreach (var a in r.Access)
        {
            var end = a.EndUtc ?? to;
            if (end < from) continue;
            var idx = _rows.FindIndex(n => n.Equals(ShortApp(a.App), StringComparison.OrdinalIgnoreCase));
            if (idx < 0) continue;
            var y = top + (idx + 1) * RowHeight + 3;
            var x1 = X(a.StartUtc < from ? from : a.StartUtc);
            var rc = new Rectangle(x1, y, Math.Max(4, X(end) - x1), RowHeight - 8);
            using var br = new SolidBrush(Colors.GetValueOrDefault(a.Capability, OtherColor));
            g.FillRectangle(br, rc);
            _hits.Add((rc, $"{ShortApp(a.App)} — {CapabilityCatalog.Name(a.Capability)}\n{a.StartUtc.ToLocalTime():dd.MM HH:mm:ss} · {(a.EndUtc is null ? "sürüyor" : ActivityAnalyzer.Dur(a.Duration(to)))}"));
        }

        if (_rows.Count == 0)
            g.DrawString("Son 24 saatte kamera/mikrofon/konum kullanımı yok.", bold, Brushes.SeaGreen, left + 10, top + RowHeight + 6);

        // Gösterge
        var ly = top + height + 14;
        var lx = 6;
        foreach (var (name, col) in new[] { ("kamera", Colors["webcam"]), ("mikrofon", Colors["microphone"]), ("konum", Colors["location"]), ("diğer", OtherColor) })
        {
            using var br = new SolidBrush(col);
            g.FillRectangle(br, lx, ly + 2, 14, 10);
            g.DrawString(name, small, Brushes.Black, lx + 18, ly - 1);
            lx += 90;
        }
    }

    /// <inheritdoc />
    protected override void OnResize(EventArgs e) { base.OnResize(e); Invalidate(); }
}
