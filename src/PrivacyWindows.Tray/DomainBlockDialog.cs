using PrivacyWindows.Core.Analysis;

namespace PrivacyWindows.Tray;

/// <summary>
/// Alan adı engeli penceresi: seçili programın izleyici/telemetri alan adları ile şu an engelli olanlar listelenir,
/// kullanıcı işaretler; ayrıca elle alan adı eklenebilir. Tamamlayınca tek UAC onayıyla hosts bölümü güncellenir.
/// </summary>
internal sealed class DomainBlockDialog : Form
{
    private readonly CheckedListBox _list = new() { Dock = DockStyle.Fill, CheckOnClick = true, IntegralHeight = false };
    private readonly TextBox _add = new() { Dock = DockStyle.Fill, PlaceholderText = "Elle alan adı ekle (örn. telemetry.example.com)" };
    private readonly Dictionary<string, string> _notes = new(StringComparer.Ordinal);

    /// <summary>Pencereyi kurar.</summary>
    /// <param name="candidates">Önerilen alan adları (ad → açıklama).</param>
    public DomainBlockDialog(IEnumerable<(string Domain, string Note)> candidates)
    {
        Text = "Alan adı engeli";
        Size = new Size(640, 520);
        StartPosition = FormStartPosition.CenterParent;
        MinimizeBox = MaximizeBox = false;
        Font = new Font("Segoe UI", 9.5f);

        var blocked = HostsBlocker.Blocked();
        foreach (var (d, n) in candidates) _notes[HostsBlocker.Normalize(d)] = n;
        foreach (var d in blocked) _notes.TryAdd(d, "engelli");
        foreach (var d in _notes.Keys.Order(StringComparer.Ordinal)) _list.Items.Add(Label(d), blocked.Contains(d));

        var info = new Label
        {
            Dock = DockStyle.Top, Height = 74, Padding = new Padding(8),
            Text = "İşaretli alan adlarına HİÇBİR program bağlanamaz (hosts dosyası). İçerik okunmaz; yalnızca adres çözümü kesilir. " +
                   "Engel tam alan adına uygulanır; program şifreli DNS ya da gömülü IP kullanıyorsa aşılabilir. " +
                   "Bazı programlar engellenince çalışmayabilir; işareti kaldırıp tekrar uygulayarak geri alırsınız."
        };
        var addRow = new TableLayoutPanel { Dock = DockStyle.Bottom, Height = 36, ColumnCount = 2 };
        addRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        addRow.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 90));
        var addBtn = new Button { Text = "Ekle", Dock = DockStyle.Fill };
        addRow.Controls.Add(_add, 0, 0);
        addRow.Controls.Add(addBtn, 1, 0);
        var ok = new Button { Text = "Uygula (UAC ister)", Dock = DockStyle.Bottom, Height = 34, DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Vazgeç", Dock = DockStyle.Bottom, Height = 30, DialogResult = DialogResult.Cancel };

        addBtn.Click += (_, _) => AddManual();
        _add.KeyDown += (_, e) => { if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; AddManual(); } };
        Controls.Add(_list);
        Controls.Add(addRow);
        Controls.Add(info);
        Controls.Add(cancel);
        Controls.Add(ok);
        AcceptButton = ok;
        CancelButton = cancel;
    }

    /// <summary>İşaretli alan adları.</summary>
    public IEnumerable<string> Selected => _list.CheckedItems.Cast<string>().Select(s => s.Split("  ")[0]);

    private string Label(string d) => _notes.TryGetValue(d, out var n) && n.Length > 0 ? $"{d}  —  {n}" : d;

    private void AddManual()
    {
        var d = HostsBlocker.Normalize(_add.Text);
        if (d.Length == 0) return;
        if (!HostsBlocker.CanBlock(d, out var reason)) { MessageBox.Show(this, reason, "Eklenemedi", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
        if (!_notes.ContainsKey(d)) { _notes[d] = "elle eklendi"; _list.Items.Add(Label(d), true); }
        _add.Clear();
    }

    /// <summary>Alan adının sınıflandırma açıklaması (öneri listesi için).</summary>
    public static string Describe(DomainUse d) => d.Tracker is { } t ? $"{t.Owner} · {t.CategoryName}" : "";
}
