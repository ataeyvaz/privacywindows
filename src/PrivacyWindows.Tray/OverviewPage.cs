using PrivacyWindows.Core.Analysis;
using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Tray;

/// <summary>
/// Genel Bakış: izleme çalışıyor mu, ne kadar veri gitti, kim kamera/mikrofona baktı, nelere dikkat etmeli.
/// Seçilen dönemin analizini gösterir; satıra çift tıklayınca ilgili programın kartına gider.
/// </summary>
internal sealed class OverviewPage : UserControl
{
    private readonly (Panel Card, Label Value, Label Sub) _status = Ui.NewCard("İzleme");
    private readonly (Panel Card, Label Value, Label Sub) _gap = Ui.NewCard("İzleme kesintisi");
    private readonly (Panel Card, Label Value, Label Sub) _out = Ui.NewCard("İnternete gönderilen");
    private readonly (Panel Card, Label Value, Label Sub) _in = Ui.NewCard("İnternetten alınan");
    private readonly (Panel Card, Label Value, Label Sub) _cam = Ui.NewCard("Kamera/mik./konum");
    private readonly (Panel Card, Label Value, Label Sub) _risk = Ui.NewCard("En yüksek risk skoru", 190);
    private readonly (Panel Card, Label Value, Label Sub) _chain = Ui.NewCard("Defter zinciri", 190);
    private readonly ListView _findings = Ui.NewList(("Önem", 70), ("Bulgu", 560), ("Ne zaman", 110));
    private readonly TextBox _findingDetail = new() { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, BackColor = SystemColors.Control };
    private readonly ListView _senders = Ui.NewList(("Program", 150), ("Gönderdi", 80), ("Aldı", 80), ("En çok konuştuğu yerler", 300));
    private readonly ListView _access = Ui.NewList(("Zaman", 100), ("Program", 150), ("Ne", 80), ("Süre", 70));
    private List<Finding> _items = [];

    /// <summary>Bir programın kartı istendi (çift tıklama).</summary>
    public event Action<string>? ProgramRequested;
    /// <summary>Zincir doğrulaması istendi (karta tıklama).</summary>
    public event Action? VerifyRequested;

    public OverviewPage()
    {
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4, Padding = new Padding(8) };
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 88));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 42));
        root.RowStyles.Add(new RowStyle(SizeType.Absolute, 54));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 58));

        var cards = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false };
        foreach (var c in new[] { _status, _gap, _out, _in, _cam, _risk, _chain }) cards.Controls.Add(c.Card);
        foreach (Control c in _chain.Card.Controls) c.Click += (_, _) => VerifyRequested?.Invoke();
        _chain.Card.Click += (_, _) => VerifyRequested?.Invoke();
        _chain.Card.Cursor = Cursors.Hand;
        root.Controls.Add(cards, 0, 0);

        var fg = new GroupBox { Text = "Dikkat edilecekler (çift tıkla: programın kartı)", Dock = DockStyle.Fill };
        fg.Controls.Add(_findings);
        root.Controls.Add(fg, 0, 1);
        root.Controls.Add(_findingDetail, 0, 2);

        var bottom = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1 };
        bottom.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 60));
        bottom.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 40));
        var sg = new GroupBox { Text = "İnternete en çok veri gönderenler (çift tıkla: kart)", Dock = DockStyle.Fill };
        sg.Controls.Add(_senders);
        var ag = new GroupBox { Text = "Kamera / mikrofon / konum kullanımı", Dock = DockStyle.Fill };
        ag.Controls.Add(_access);
        bottom.Controls.Add(sg, 0, 0);
        bottom.Controls.Add(ag, 1, 0);
        root.Controls.Add(bottom, 0, 3);
        Controls.Add(root);

        _findings.SelectedIndexChanged += (_, _) =>
        {
            if (_findings.SelectedItems.Count == 0) return;
            var f = _items[(int)_findings.SelectedItems[0].Tag!];
            _findingDetail.Text = f.Title + "\r\n" + f.Detail;
        };
        _findings.DoubleClick += (_, _) =>
        {
            if (_findings.SelectedItems.Count == 0) return;
            if (_items[(int)_findings.SelectedItems[0].Tag!].Program is { } p) ProgramRequested?.Invoke(p);
        };
        _senders.DoubleClick += (_, _) =>
        {
            if (_senders.SelectedItems.Count > 0) ProgramRequested?.Invoke((string)_senders.SelectedItems[0].Tag!);
        };
    }

    /// <summary>Analiz sonucunu ekrana yazar.</summary>
    /// <param name="r">Analiz.</param>
    /// <param name="chainOk">Son zincir doğrulama sonucu (null = yapılmadı).</param>
    /// <param name="chainAt">Doğrulama zamanı.</param>
    public void Show(ActivityReport r, bool? chainOk, DateTime? chainAt)
    {
        var h = r.Health;
        if (h.SilentNow) Set(_status, "SESSİZ", Ui.Red, h.LastHeartbeatUtc is { } lh ? $"son kalp atışı {Ui.Ago(lh)}" : "kalp atışı yok");
        else Set(_status, "Çalışıyor", Ui.Green, h.LastHeartbeatUtc is { } l2 ? $"son kalp atışı {Ui.Ago(l2)}" : "bu dönemde kalp atışı yok");
        if (h.Gaps.Count == 0) Set(_gap, "Yok", Ui.Green, "tam izlendi");
        else Set(_gap, ActivityAnalyzer.Dur(h.Downtime), Ui.Red, $"{h.Gaps.Count} kesinti");
        Set(_out, EventSummary.Bytes(r.TotalOut), Color.Black, "yerel ağ hariç");
        Set(_in, EventSummary.Bytes(r.TotalIn), Color.Black, $"{r.ProcessStarts:N0} program çalıştı");
        Set(_cam, r.Access.Count.ToString(), r.Access.Count > 0 ? Ui.Amber : Ui.Green, r.Access.Count > 0 ? "oturum — aşağıda" : "erişim yok");
        var top = r.Programs.Values.Where(p => !p.Image.StartsWith("pid:", StringComparison.Ordinal)).OrderByDescending(p => p.Risk.Score).FirstOrDefault();
        if (top is null || top.Risk.Score == 0) Set(_risk, "0 / 100", Ui.Green, "öne çıkan program yok");
        else Set(_risk, $"{top.Risk.Score} / 100", top.Risk.Level == RiskLevel.Yuksek ? Ui.Red : top.Risk.Level == RiskLevel.Orta ? Ui.Amber : Ui.Green, top.Name);
        _ = chainAt;
        if (chainOk is null) Set(_chain, "Doğrulanmadı", Ui.Gray, "doğrulamak için tıkla");
        else if (chainOk == true) Set(_chain, "Sağlam ✓", Ui.Green, $"{chainAt?.ToLocalTime():HH:mm} — yeniden için tıkla");
        else Set(_chain, "BOZUK ✗", Ui.Red, "kurcalanmış olabilir!");

        _items = r.Findings.Take(300).ToList();
        _findings.BeginUpdate();
        _findings.Items.Clear();
        for (var i = 0; i < _items.Count; i++)
        {
            var f = _items[i];
            var it = new ListViewItem(Ui.SeverityText(f.Severity)) { Tag = i, BackColor = Ui.RowColor(f.Severity) };
            it.SubItems.Add(f.Title);
            it.SubItems.Add(f.TimeUtc is { } t ? t.ToLocalTime().ToString("dd.MM HH:mm") : "");
            _findings.Items.Add(it);
        }
        if (_items.Count == 0)
            _findings.Items.Add(new ListViewItem(["", "Bu dönemde dikkat gerektiren bir bulgu yok.", ""]));
        _findings.EndUpdate();
        if (_findings.Items.Count > 0) _findings.Items[0].Selected = true;

        _senders.BeginUpdate();
        _senders.Items.Clear();
        foreach (var p in r.Programs.Values.Where(p => p.BytesOut + p.BytesIn > 0).OrderByDescending(p => p.BytesOut).Take(20))
        {
            var it = new ListViewItem(p.Name) { Tag = p.Image };
            it.SubItems.Add(EventSummary.Bytes(p.BytesOut));
            it.SubItems.Add(EventSummary.Bytes(p.BytesIn));
            it.SubItems.Add(string.Join(", ", p.Domains.Values.OrderByDescending(d => d.BytesOut + d.BytesIn).Take(3).Select(d => d.Name)));
            if (p.TrackerDomains.Any()) it.ForeColor = Ui.Amber;
            _senders.Items.Add(it);
        }
        _senders.EndUpdate();

        _access.BeginUpdate();
        _access.Items.Clear();
        foreach (var a in r.Access.Take(60))
        {
            var it = new ListViewItem(a.StartUtc.ToLocalTime().ToString("dd.MM HH:mm:ss"));
            it.SubItems.Add(EventSummary.ShortName(a.App));
            it.SubItems.Add(a.CapabilityName);
            it.SubItems.Add(a.EndUtc is null ? "sürüyor" : ActivityAnalyzer.Dur(a.Duration(r.ToUtc)));
            if (a.EndUtc is null) it.ForeColor = Ui.Red;
            _access.Items.Add(it);
        }
        _access.EndUpdate();
    }

    private static void Set((Panel Card, Label Value, Label Sub) c, string value, Color color, string sub)
    {
        c.Value.Text = value;
        c.Value.ForeColor = color;
        c.Sub.Text = sub;
    }
}
