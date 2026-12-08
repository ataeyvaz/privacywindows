using System.Text;
using PrivacyWindows.Core.Analysis;
using PrivacyWindows.Core.Capability;
using PrivacyWindows.Core.Evidence;
using PrivacyWindows.Core.Inventory;

namespace PrivacyWindows.Tray;

/// <summary>
/// Programlar: solda programlar (en çok veri gönderen üstte), sağda seçilen programın "kartı":
/// kim imzalamış, kim başlatmış, nereye ne kadar veri gitti, hangi alan adı ne işe yarıyor, kamera/mikrofon geçmişi.
/// </summary>
internal sealed class ProgramsPage : UserControl
{
    private readonly TextBox _filter = new() { Dock = DockStyle.Top, PlaceholderText = "Program ara…" };
    private readonly ListView _list = Ui.NewList(("Program", 150), ("Risk", 48), ("Gönderdi", 70), ("Aldı", 70), ("Not", 110));
    private readonly RichTextBox _card = new() { Dock = DockStyle.Fill, ReadOnly = true, BackColor = Color.White, BorderStyle = BorderStyle.None, Padding = new Padding(8) };
    private readonly Button _block = new() { Text = "İnternetten kes…", Dock = DockStyle.Bottom, Height = 30, Enabled = false };
    private readonly Button _domains = new() { Text = "Alan adı engelle (telemetri/izleyici)…", Dock = DockStyle.Bottom, Height = 30 };
    private readonly Button _trust = new() { Text = "Güvenilir olarak işaretle", Dock = DockStyle.Bottom, Height = 30, Enabled = false };
    private readonly CheckBox _showIdle = new() { Text = "Kurulu ama bu dönemde çalışmayan programları da göster", Dock = DockStyle.Top, Checked = true, Padding = new Padding(4, 0, 0, 0) };
    private readonly Dictionary<string, ProgramActivity> _idle = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _idleSoftware = new(StringComparer.OrdinalIgnoreCase);
    private bool _idleLoaded;
    private ActivityReport? _report;
    private string? _selected;

    /// <summary>Güvenilir işareti değişti (analizin yenilenmesi gerekir).</summary>
    public event Action? TrustChanged;

    public ProgramsPage()
    {
        var split = new SplitContainer { Dock = DockStyle.Fill };
        var placed = false;
        // Bölücü konumu, denetim gerçek boyutunu aldıktan sonra ayarlanmalı (aksi halde kart paneli çok dar kalır).
        SizeChanged += (_, _) => { if (!placed && Width > 400) { placed = true; split.SplitterDistance = (int)(Width * 0.42); } };
        split.Panel1.Controls.Add(_list);
        split.Panel1.Controls.Add(_trust);
        split.Panel1.Controls.Add(_block);
        split.Panel1.Controls.Add(_domains);
        split.Panel1.Controls.Add(_showIdle);
        split.Panel1.Controls.Add(_filter);
        _showIdle.CheckedChanged += (_, _) => Fill();
        _trust.Click += (_, _) =>
        {
            if (_selected is not { } path) return;
            var now = !Program.Settings.IsTrusted(path);
            Program.Settings.SetTrusted(path, now);
            Program.Settings.Save();
            TrustChanged?.Invoke();
        };
        _block.Click += (_, _) => ToggleBlock();
        _domains.Click += (_, _) => BlockDomains();
        split.Panel2.Controls.Add(_card);
        Controls.Add(split);
        _filter.TextChanged += (_, _) => Fill();
        _list.SelectedIndexChanged += (_, _) =>
        {
            if (_list.SelectedItems.Count == 0 || _report is null) return;
            _selected = (string)_list.SelectedItems[0].Tag!;
            UpdateBlockButton();
            if (_report.Programs.TryGetValue(_selected, out var p) || _idle.TryGetValue(_selected, out p)) ShowCard(p);
        };
    }

    /// <summary>Analiz sonucunu yükler; seçili program korunur.</summary>
    public void Show(ActivityReport r)
    {
        _report = r;
        if (!_idleLoaded)
        {
            _idleLoaded = true;
            // Kurulu yazılımların exe'leri arka planda bulunur; bitince liste yenilenir.
            _ = Task.Run(() => SystemInventory.FindExecutables(SystemInventory.ReadInstalledPrograms())).ContinueWith(t =>
            {
                if (t.IsFaulted) return;
                foreach (var (exe, sw) in t.Result)
                {
                    _idle[exe] = new ProgramActivity { Image = exe };
                    _idleSoftware[exe] = sw;
                }
                try { BeginInvoke(Fill); } catch (InvalidOperationException) { }
            });
        }
        Fill();
    }

    /// <summary>Belirli bir programı seçer ve kartını gösterir.</summary>
    public void Select(string image)
    {
        _filter.Text = "";
        _selected = image;
        Fill();
    }

    private void Fill()
    {
        if (_report is null) return;
        var q = _filter.Text.Trim();
        var progs = _report.Programs.Values
            .Where(p => !p.Image.StartsWith("pid:", StringComparison.Ordinal))
            .Where(p => q.Length == 0 || p.Image.Contains(q, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(p => p.Risk.Score).ThenByDescending(p => p.BytesOut).ThenByDescending(p => p.BytesIn).ThenByDescending(p => p.Starts)
            .Take(1500).ToList();
        _list.BeginUpdate();
        _list.Items.Clear();
        ListViewItem? pick = null;
        foreach (var p in progs)
        {
            var it = new ListViewItem(p.Name) { Tag = p.Image };
            it.SubItems.Add(p.Risk.Score.ToString());
            it.SubItems.Add(EventSummary.Bytes(p.BytesOut));
            it.SubItems.Add(EventSummary.Bytes(p.BytesIn));
            var notes = new List<string>();
            if (p.Signature?.Status is "unsigned") notes.Add(ActivityAnalyzer.IsPackagedAppPath(p.Image) ? "Mağaza paketi" : "imzasız");
            if (p.Signature?.Status is "tampered") notes.Add("DEĞİŞTİRİLMİŞ");
            if (p.Access.Count > 0) notes.Add("kamera/mik.");
            if (p.TrackerDomains.Any()) notes.Add("izleyici");
            if (p.Trusted) notes.Add("güvenilir");
            it.SubItems.Add(string.Join(", ", notes));
            if (p.Signature?.Status is "tampered") it.BackColor = Ui.RowColor(Severity.Uyari);
            else if (p.Access.Count > 0 && p.Signature?.Status is "unsigned" or "untrusted" && !ActivityAnalyzer.IsPackagedAppPath(p.Image)) it.BackColor = Ui.RowColor(Severity.Uyari);
            else if (notes.Count > 0) it.ForeColor = Ui.Amber;
            _list.Items.Add(it);
            if (p.Image.Equals(_selected, StringComparison.OrdinalIgnoreCase)) pick = it;
        }
        if (_showIdle.Checked)
            foreach (var (exe, stub) in _idle.OrderBy(x => _idleSoftware[x.Key], StringComparer.CurrentCultureIgnoreCase).ThenBy(x => x.Key))
            {
                if (_report.Programs.ContainsKey(exe) || (q.Length > 0 && !exe.Contains(q, StringComparison.OrdinalIgnoreCase) && !_idleSoftware[exe].Contains(q, StringComparison.OrdinalIgnoreCase))) continue;
                var it = new ListViewItem(stub.Name) { Tag = exe, ForeColor = Ui.Gray };
                it.SubItems.Add("—");
                it.SubItems.Add("");
                it.SubItems.Add("");
                it.SubItems.Add(Program.Settings.IsTrusted(exe) ? "çalışmadı, güvenilir" : "çalışmadı");
                _list.Items.Add(it);
                if (exe.Equals(_selected, StringComparison.OrdinalIgnoreCase)) pick = it;
            }
        _list.EndUpdate();
        if (pick is not null) { pick.Selected = true; pick.EnsureVisible(); }
        else if (_list.Items.Count > 0 && _selected is null) _list.Items[0].Selected = true;
    }

    private void UpdateBlockButton()
    {
        _trust.Enabled = _selected is not null;
        _trust.Text = _selected is not null && Program.Settings.IsTrusted(_selected) ? "Güvenilir işaretini KALDIR" : "Güvenilir olarak işaretle (uyarı/bildirim kesilir, kayıt sürer)";
        if (_selected is null) { _block.Enabled = false; return; }
        var ok = FirewallBlocker.CanBlock(_selected, out _);
        _block.Enabled = ok;
        _block.Text = !ok ? "İnternetten kes… (bu program engellenemez)" : FirewallBlocker.IsBlocked(_selected) ? "İnternet erişimini yeniden AÇ…" : "İnternetten kes…";
    }

    /// <summary>Seçili programın izleyici alan adlarını (ve mevcut engelleri) listeler; işaretlenenleri hosts ile engeller (UAC).</summary>
    private void BlockDomains()
    {
        var cands = _selected is not null && _report?.Programs.TryGetValue(_selected, out var pa) == true
            ? pa.TrackerDomains.Where(d => d.IsDomain).Select(d => (d.Name, DomainBlockDialog.Describe(d))).ToList()
            : [];
        using var dlg = new DomainBlockDialog(cands);
        if (dlg.ShowDialog(this) != DialogResult.OK) return;
        var chosen = dlg.Selected.ToList();
        if (!HostsBlocker.Apply(chosen))
            MessageBox.Show(this, "İşlem tamamlanamadı (yönetici onayı verilmedi ya da hosts dosyası güncellenemedi).", "Alan adı engeli", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        else
            MessageBox.Show(this, chosen.Count == 0 ? "Tüm alan adı engelleri kaldırıldı." : $"{chosen.Count} alan adı engellendi. Açık programlar önbelleğe aldıkları adresi bir süre kullanabilir; gerekirse programı yeniden başlatın.", "Alan adı engeli", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    /// <summary>Seçili programın giden bağlantısını güvenlik duvarı kuralıyla keser ya da geri açar (UAC ister).</summary>
    private void ToggleBlock()
    {
        if (_selected is not { } path) return;
        if (!FirewallBlocker.CanBlock(path, out var reason)) { MessageBox.Show(this, reason, "Engellenemez", MessageBoxButtons.OK, MessageBoxIcon.Information); return; }
        var blocked = FirewallBlocker.IsBlocked(path);
        var msg = blocked
            ? $"{Path.GetFileName(path)} için internet engeli kaldırılacak. Devam edilsin mi?"
            : $"{Path.GetFileName(path)} internete HİÇ çıkamayacak (giden bağlantılar engellenir). Program çalışmayı sürdürür ama ağ gerektiren işlevleri bozulabilir.\n\nWindows Güvenlik Duvarı'na bir kural eklenecek; yönetici onayı (UAC) istenecek. Kuralı istediğiniz an buradan ya da Güvenlik Duvarı ayarlarından silebilirsiniz.\n\nDevam edilsin mi?";
        if (MessageBox.Show(this, msg, "Onay", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        var done = FirewallBlocker.Apply(path, block: !blocked);
        UpdateBlockButton();
        if (!done) MessageBox.Show(this, "İşlem tamamlanamadı (yönetici onayı verilmedi ya da kural eklenemedi).", "Güvenlik duvarı", MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }

    private void ShowCard(ProgramActivity p)
    {
        var r = _report!;
        var c = _card;
        c.Clear();
        void Head(string t) { c.SelectionFont = new Font("Segoe UI Semibold", 10.5f); c.SelectionColor = Color.FromArgb(0x1F, 0x4E, 0x79); c.AppendText("\n" + t + "\n"); }
        void Line(string t, Color? col = null) { c.SelectionFont = new Font("Segoe UI", 9.5f); c.SelectionColor = col ?? Color.Black; c.AppendText(t + "\n"); }

        c.SelectionFont = new Font("Segoe UI Semibold", 15f);
        c.SelectionColor = Color.Black;
        c.AppendText(p.Name + "\n");
        c.SelectionFont = new Font("Segoe UI", 8.5f);
        c.SelectionColor = Ui.Gray;
        c.AppendText(p.Image + "\n");

        if (Program.Settings.IsTrusted(p.Image))
            Line("✔ Güvenilir olarak işaretli: bu program için uyarılar Bilgi'ye indirilir ve bildirim gösterilmez. Arka plan etkinliği yine kaydedilir; imza sahibi değişirse yine UYARI verilir.", Ui.Green);
        if (_idleSoftware.TryGetValue(p.Image, out var software) && !_report!.Programs.ContainsKey(p.Image))
            Line($"Kurulu yazılım: {software}. Bu dönemde çalıştırılmadı; kayıt oluşunca burada etkinliği görünür.", Ui.Gray);

        Head($"Risk skoru: {p.Risk.Score} / 100 — {p.Risk.LevelName}");
        if (p.Risk.Components.Count == 0) Line("Skora katkı yapan bir bulgu yok.", Ui.Green);
        foreach (var rc in p.Risk.Components)
            Line($"  {(rc.Points >= 0 ? "+" : "")}{rc.Points}  {rc.Reason}", p.Risk.Level == RiskLevel.Yuksek ? Ui.Red : p.Risk.Level == RiskLevel.Orta ? Ui.Amber : null);
        Line("Skor, bu dönemdeki bulgulardan hesaplanır (Uyarı +25, Dikkat +10, imza sorunu +10/+40). Bir yargı değil, öncelik sıralamasıdır.", Ui.Gray);

        Head("Kimlik (kim yayımlamış?)");
        if (p.Signature is { } s)
        {
            Line(ActivityAnalyzer.SigText(s, p.Image) + (s.Catalog ? " (Windows kataloğu üzerinden)" : ""),
                s.Status is "valid" || ActivityAnalyzer.IsPackagedAppPath(p.Image) ? Ui.Green : s.Status is "unsigned" ? Ui.Amber : Ui.Red);
            if (s.Issuer is not null) Line("Sertifika veren: " + s.Issuer);
            if (s.Sha256 is not null) Line("SHA-256: " + s.Sha256);
            if (s.Status == "unsigned" && !ActivityAnalyzer.IsPackagedAppPath(p.Image)) Line("İmzasız olmak kötü niyet demek değildir ama yayımcı doğrulanamaz.");
        }
        else Line("İmza bilgisi yok (dönem dışı ya da henüz doğrulanmadı).", Ui.Gray);

        var sdks = SdkScanner.Scan(p.Image);
        if (sdks.Count > 0)
        {
            c.SelectionFont = new Font("Segoe UI", 9f, FontStyle.Bold); c.SelectionColor = Color.Black;
            c.AppendText("Klasöründe bulunan izleme/analitik kütüphaneleri (yalnızca dosya adından; kullanıldığı anlamına gelmez):\n");
            foreach (var h in sdks) Line($"  • {h.Product} — {h.Kind}  [{h.File}]", Ui.Amber);
        }

        Head("Etkinlik");
        Line($"Bu dönemde {p.Starts} kez başlatıldı."
            + (p.Parents.Count > 0 ? " Başlatanlar: " + string.Join(", ", p.Parents.OrderByDescending(x => x.Value).Take(5).Select(x => $"{x.Key} ({x.Value}×)")) : ""));

        Head("İnternet trafiği");
        Line($"Gönderdi: {EventSummary.Bytes(p.BytesOut)}   ·   Aldı: {EventSummary.Bytes(p.BytesIn)}   ·   Yerel ağ/bu bilgisayar: {EventSummary.Bytes(p.LocalBytes)}");
        if (p.LockedBytesOut > 0) Line($"Ekran kilitliyken (siz başında değilken) gönderdiği: {EventSummary.Bytes(p.LockedBytesOut)}", p.LockedBytesOut >= ActivityAnalyzer.LockedUploadAttention ? Ui.Amber : Ui.Gray);
        if (p.BytesOut > 2 * p.BytesIn && p.BytesOut > 1_000_000) Line("Aldığından belirgin fazla veri gönderiyor (yükleme ağırlıklı).", Ui.Amber);
        if (p.Domains.Count > 0)
        {
            c.SelectionFont = new Font("Segoe UI", 9f, FontStyle.Bold); c.SelectionColor = Color.Black;
            c.AppendText("Konuştuğu yerler (en çok gönderilenden):\n");
            foreach (var d in p.Domains.Values.OrderByDescending(d => d.BytesOut).ThenByDescending(d => d.BytesIn).Take(25))
            {
                var tag = d.Tracker is { } t ? $"  [{t.CategoryName} — {t.Owner}]" : d.IsDomain ? "" : "  [alan adı bilinmiyor]";
                if (d.Country is { } cn) tag += $"  ({PrivacyWindows.Core.Network.GeoIpDatabase.CountryName(cn)})";
                Line($"  • {d.Name}{tag}   ↑{EventSummary.Bytes(d.BytesOut)} ↓{EventSummary.Bytes(d.BytesIn)}",
                    d.Tracker is { IsPrivacyRelevant: true } ? Ui.Amber : null);
            }
            if (p.Domains.Count > 25) Line($"  … ve {p.Domains.Count - 25} yer daha");
        }
        var dnsOnly = p.TrackerDnsOnly.ToList();
        if (dnsOnly.Count > 0)
        {
            c.SelectionFont = new Font("Segoe UI", 9f, FontStyle.Bold); c.SelectionColor = Color.Black;
            c.AppendText("Yalnızca adını sorduğu izleyiciler (bağlantı kaydı yok):\n");
            foreach (var n in dnsOnly.Take(15)) Line($"  • {n}  [{TrackerList.Classify(n)!.CategoryName} — {TrackerList.Classify(n)!.Owner}]", Ui.Amber);
        }

        Head("İstek adresleri (URL)");
        if (p.Urls.Count == 0)
            Line("Kayıtlı adres yok. (Yalnızca WinINet/WinHTTP kullanan programlar görünür; tarayıcılar, curl, PowerShell 5.1, .NET ve Node görünmez.)", Ui.Gray);
        else
        {
            foreach (var u in p.Urls.Values.OrderByDescending(u => u.LastUtc).Take(25))
                Line($"  • {u.Display}{(u.QueryKeys.Count > 0 ? "  ?" + string.Join("&", u.QueryKeys.Select(k => k + "=…")) : "")}   ({u.Count}×, {(u.Via == "wininet" ? "WinINet" : "WinHTTP")})",
                    u.IsCertInfrastructure ? Ui.Gray : System.Net.IPAddress.TryParse(u.Host, out _) ? Ui.Red : null);
            if (p.Urls.Count > 25) Line($"  … ve {p.Urls.Count - 25} adres daha");
            Line("Sorgu değerleri, parolalar ve içerik kaydedilmez; yalnızca parametre adları görünür.", Ui.Gray);
        }

        Head("Windows izinleri (bu program için)");
        var perms = SystemInventory.ReadPermissions().Where(x => !x.Packaged && x.App.Equals(p.Image, StringComparison.OrdinalIgnoreCase))
            .OrderByDescending(x => x.Allowed).ThenBy(x => x.CapabilityName).ToList();
        if (perms.Count == 0) Line("Windows'un izin kaydında bu program için bir kayıt yok (hiç izin istememiş olabilir ya da kayıt masaüstü programlarına özel değil).", Ui.Gray);
        foreach (var x in perms)
            Line($"  • {x.CapabilityName}: {(x.Allowed ? "izinli" : "reddedildi")}" + (x.LastUsedUtc is { } lu ? $" — son kullanım {lu.ToLocalTime():dd.MM.yyyy HH:mm}" : " — hiç kullanmamış"),
                x.Allowed && CapabilityCatalog.IsSensitive(x.Capability) ? Ui.Amber : Ui.Gray);
        if (perms.Count > 0) Line("Masaüstü programları için Windows tek bir genel anahtar tutar; bu liste kaydın gösterdiğidir, programa özel engel anlamına gelmez.", Ui.Gray);

        Head("Kamera / mikrofon / konum");
        if (p.Access.Count == 0) Line("Bu dönemde erişim kaydı yok.");
        foreach (var a in p.Access.Take(20))
            Line($"  • {a.StartUtc.ToLocalTime():dd.MM HH:mm:ss} — {a.CapabilityName}, {(a.EndUtc is null ? "sürüyor" : ActivityAnalyzer.Dur(a.Duration(r.ToUtc)))}");

        var mine = r.Findings.Where(f => f.Program is not null && f.Program.Equals(p.Image, StringComparison.OrdinalIgnoreCase)).ToList();
        Head("Değerlendirme");
        if (mine.Count == 0) Line("Bu program için özel bir bulgu yok.");
        foreach (var f in mine)
            Line($"[{Ui.SeverityText(f.Severity)}] {f.Title}\n    {f.Detail}", f.Severity == Severity.Uyari ? Ui.Red : f.Severity == Severity.Dikkat ? Ui.Amber : null);
        c.SelectionStart = 0;
        c.ScrollToCaret();
    }
}
