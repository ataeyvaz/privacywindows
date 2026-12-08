using PrivacyWindows.Core.Capability;
using PrivacyWindows.Core.Evidence;
using PrivacyWindows.Core.Inventory;

namespace PrivacyWindows.Tray;

/// <summary>
/// Envanter: hangi program hangi yeteneğe (kamera, mikrofon, dosyalar, kişiler…) izinli, en son ne zaman kullandı;
/// ayrıca kurulu yazılımlar. Veri kayıt defterinden salt-okur okunur; hiçbir şey değiştirilmez ya da gönderilmez.
/// </summary>
internal sealed class InventoryPage : UserControl
{
    private const string AllCapabilities = "(tüm yetenekler)";
    private readonly ComboBox _cap = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 200 };
    private readonly CheckBox _onlyAllowed = new() { Text = "Yalnızca izinli olanlar", AutoSize = true, Checked = true, Margin = new Padding(8, 5, 0, 0) };
    private readonly TextBox _search = new() { Width = 200, PlaceholderText = "Program ara…" };
    private readonly Button _reload = new() { Text = "Yenile", AutoSize = true };
    private readonly Button _toggle = new() { Text = "Seçili izni kapat / aç", AutoSize = true };
    private readonly Button _settings = new() { Text = "Windows gizlilik ayarlarını aç", AutoSize = true };
    private readonly Label _info = new() { AutoSize = true, ForeColor = Ui.Gray, Margin = new Padding(10, 7, 0, 0) };
    private readonly ListView _perms = Ui.NewList(("Program", 260), ("Yetenek", 170), ("Durum", 80), ("Son kullanım", 130));
    private readonly ListView _installed = Ui.NewList(("Yazılım", 280), ("Yayımcı", 200), ("Sürüm", 100), ("Kurulum tarihi", 100));
    private List<PermissionRow> _rows = [];
    private List<InstalledProgram> _programs = [];
    private bool _loaded, _loading;

    public InventoryPage()
    {
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, RowCount = 3, ColumnCount = 1 };
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 55));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 45));

        var bar = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = false, Padding = new Padding(6) };
        bar.Controls.AddRange([new Label { Text = "Yetenek:", AutoSize = true, Margin = new Padding(0, 8, 4, 0) }, _cap, _onlyAllowed,
            new Label { Text = "Ara:", AutoSize = true, Margin = new Padding(12, 8, 4, 0) }, _search, _reload, _toggle, _settings, _info]);
        root.Controls.Add(bar, 0, 0);

        var pg = new GroupBox { Text = "Program izinleri (Windows'un izin kaydı; en son kullanılan üstte)", Dock = DockStyle.Fill };
        pg.Controls.Add(_perms);
        root.Controls.Add(pg, 0, 1);
        var ig = new GroupBox { Text = "Kurulu yazılımlar", Dock = DockStyle.Fill };
        ig.Controls.Add(_installed);
        root.Controls.Add(ig, 0, 2);
        Controls.Add(root);

        _cap.Items.Add(AllCapabilities);
        _cap.SelectedIndex = 0;
        _cap.SelectedIndexChanged += (_, _) => Fill();
        _onlyAllowed.CheckedChanged += (_, _) => Fill();
        _search.TextChanged += (_, _) => Fill();
        _reload.Click += async (_, _) => await LoadAsync(force: true);
        _settings.Click += (_, _) => PermissionTools.OpenPrivacySettings(SelectedRow?.Capability ?? "");
        _toggle.Click += async (_, _) =>
        {
            if (SelectedRow is not { } r) { MessageBox.Show(this, "Önce izin listesinden bir satır seçin.", "İzin", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
            if (!r.Packaged)
            {
                MessageBox.Show(this, "Bu klasik bir masaüstü programı. Windows bunlar için program bazlı izin tutmaz; tek bir genel anahtar vardır. \"Windows gizlilik ayarlarını aç\" düğmesiyle o anahtara ulaşabilirsiniz ya da Programlar sekmesinden programı kapatabilirsiniz.", "Program bazlı izin yok", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            var verb = r.Allowed ? "KAPATILACAK" : "AÇILACAK";
            if (MessageBox.Show(this, $"{r.App} için {r.CapabilityName} izni {verb}. Devam edilsin mi?", "İzin değişikliği", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            if (!PermissionTools.SetPackagedPermission(r.Capability, r.App, allow: !r.Allowed))
                MessageBox.Show(this, "İzin değiştirilemedi.", "İzin", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            await LoadAsync(force: true);
        };
        VisibleChanged += async (_, _) => { if (Visible) await LoadAsync(force: false); };
    }

    /// <summary>İlk görünüşte (ya da zorla) veriyi arka planda okur.</summary>
    public async Task LoadAsync(bool force)
    {
        if (_loading || (_loaded && !force)) return;
        _loading = true;
        _info.Text = "okunuyor…";
        try
        {
            var (rows, progs) = await Task.Run(() => (SystemInventory.ReadPermissions(), SystemInventory.ReadInstalledPrograms()));
            _rows = rows;
            _programs = progs;
            _loaded = true;
            var caps = rows.Select(r => r.Capability).Distinct().OrderBy(CapabilityCatalog.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
            var keep = _cap.SelectedItem as string;
            _cap.Items.Clear();
            _cap.Items.Add(AllCapabilities);
            foreach (var c in caps) _cap.Items.Add($"{CapabilityCatalog.Name(c)} ({c})");
            _cap.SelectedIndex = Math.Max(0, keep is null ? 0 : _cap.Items.IndexOf(keep));
            Fill();
        }
        catch (Exception ex) { _info.Text = "okunamadı: " + ex.Message; }
        finally { _loading = false; }
    }

    private PermissionRow? SelectedRow => _perms.SelectedItems.Count > 0 ? _perms.SelectedItems[0].Tag as PermissionRow : null;

    private void Fill()
    {
        var capText = _cap.SelectedItem as string;
        var cap = capText is null || capText == AllCapabilities ? null : capText[(capText.LastIndexOf('(') + 1)..].TrimEnd(')');
        var q = _search.Text.Trim();
        var shown = _rows
            .Where(r => (cap is null || r.Capability.Equals(cap, StringComparison.OrdinalIgnoreCase))
                && (!_onlyAllowed.Checked || r.Allowed)
                && (q.Length == 0 || r.App.Contains(q, StringComparison.OrdinalIgnoreCase)))
            .OrderByDescending(r => r.LastUsedUtc ?? DateTime.MinValue).ThenBy(r => r.App, StringComparer.OrdinalIgnoreCase)
            .Take(2000).ToList();

        _perms.BeginUpdate();
        _perms.Items.Clear();
        foreach (var r in shown)
        {
            var it = new ListViewItem(r.Packaged ? r.App : EventSummary.ShortName(r.App)) { ToolTipText = r.App, Tag = r };
            it.SubItems.Add(r.CapabilityName);
            it.SubItems.Add(r.Allowed ? "izinli" : "reddedildi");
            it.SubItems.Add(r.LastUsedUtc is { } t ? t.ToLocalTime().ToString("dd.MM.yyyy HH:mm") : "hiç");
            if (r.Allowed && r.LastUsedUtc is { } recent && DateTime.UtcNow - recent < TimeSpan.FromDays(1)) it.ForeColor = Ui.Amber;
            if (!r.Allowed) it.ForeColor = Ui.Gray;
            _perms.Items.Add(it);
        }
        _perms.EndUpdate();

        _installed.BeginUpdate();
        _installed.Items.Clear();
        foreach (var p in _programs.Where(p => q.Length == 0 || p.Name.Contains(q, StringComparison.OrdinalIgnoreCase) || p.Publisher.Contains(q, StringComparison.OrdinalIgnoreCase)))
        {
            var it = new ListViewItem(p.Name) { ToolTipText = p.Location };
            it.SubItems.Add(p.Publisher);
            it.SubItems.Add(p.Version);
            it.SubItems.Add(p.InstallDate is { } d ? d.ToString("dd.MM.yyyy") : "");
            _installed.Items.Add(it);
        }
        _installed.EndUpdate();
        _info.Text = $"{shown.Count:N0} izin satırı · {_installed.Items.Count:N0} kurulu yazılım";
    }
}
