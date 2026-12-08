using System.Text;
using PrivacyWindows.Core.Analysis;
using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Tray;

/// <summary>
/// Programlar: solda programlar (en çok veri gönderen üstte), sağda seçilen programın "kartı":
/// kim imzalamış, kim başlatmış, nereye ne kadar veri gitti, hangi alan adı ne işe yarıyor, kamera/mikrofon geçmişi.
/// </summary>
internal sealed class ProgramsPage : UserControl
{
    private readonly TextBox _filter = new() { Dock = DockStyle.Top, PlaceholderText = "Program ara…" };
    private readonly ListView _list = Ui.NewList(("Program", 170), ("Gönderdi", 75), ("Aldı", 75), ("Not", 120));
    private readonly RichTextBox _card = new() { Dock = DockStyle.Fill, ReadOnly = true, BackColor = Color.White, BorderStyle = BorderStyle.None, Padding = new Padding(8) };
    private ActivityReport? _report;
    private string? _selected;

    public ProgramsPage()
    {
        var split = new SplitContainer { Dock = DockStyle.Fill };
        var placed = false;
        // Bölücü konumu, denetim gerçek boyutunu aldıktan sonra ayarlanmalı (aksi halde kart paneli çok dar kalır).
        SizeChanged += (_, _) => { if (!placed && Width > 400) { placed = true; split.SplitterDistance = (int)(Width * 0.42); } };
        split.Panel1.Controls.Add(_list);
        split.Panel1.Controls.Add(_filter);
        split.Panel2.Controls.Add(_card);
        Controls.Add(split);
        _filter.TextChanged += (_, _) => Fill();
        _list.SelectedIndexChanged += (_, _) =>
        {
            if (_list.SelectedItems.Count == 0 || _report is null) return;
            _selected = (string)_list.SelectedItems[0].Tag!;
            if (_report.Programs.TryGetValue(_selected, out var p)) ShowCard(p);
        };
    }

    /// <summary>Analiz sonucunu yükler; seçili program korunur.</summary>
    public void Show(ActivityReport r)
    {
        _report = r;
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
            .OrderByDescending(p => p.BytesOut).ThenByDescending(p => p.BytesIn).ThenByDescending(p => p.Starts)
            .Take(1500).ToList();
        _list.BeginUpdate();
        _list.Items.Clear();
        ListViewItem? pick = null;
        foreach (var p in progs)
        {
            var it = new ListViewItem(p.Name) { Tag = p.Image };
            it.SubItems.Add(EventSummary.Bytes(p.BytesOut));
            it.SubItems.Add(EventSummary.Bytes(p.BytesIn));
            var notes = new List<string>();
            if (p.Signature?.Status is "unsigned") notes.Add(ActivityAnalyzer.IsPackagedAppPath(p.Image) ? "Mağaza paketi" : "imzasız");
            if (p.Signature?.Status is "tampered") notes.Add("DEĞİŞTİRİLMİŞ");
            if (p.Access.Count > 0) notes.Add("kamera/mik.");
            if (p.TrackerDomains.Any()) notes.Add("izleyici");
            it.SubItems.Add(string.Join(", ", notes));
            if (p.Signature?.Status is "tampered") it.BackColor = Ui.RowColor(Severity.Uyari);
            else if (p.Access.Count > 0 && p.Signature?.Status is "unsigned" or "untrusted" && !ActivityAnalyzer.IsPackagedAppPath(p.Image)) it.BackColor = Ui.RowColor(Severity.Uyari);
            else if (notes.Count > 0) it.ForeColor = Ui.Amber;
            _list.Items.Add(it);
            if (p.Image.Equals(_selected, StringComparison.OrdinalIgnoreCase)) pick = it;
        }
        _list.EndUpdate();
        if (pick is not null) { pick.Selected = true; pick.EnsureVisible(); }
        else if (_list.Items.Count > 0 && _selected is null) _list.Items[0].Selected = true;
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

        Head("Etkinlik");
        Line($"Bu dönemde {p.Starts} kez başlatıldı."
            + (p.Parents.Count > 0 ? " Başlatanlar: " + string.Join(", ", p.Parents.OrderByDescending(x => x.Value).Take(5).Select(x => $"{x.Key} ({x.Value}×)")) : ""));

        Head("İnternet trafiği");
        Line($"Gönderdi: {EventSummary.Bytes(p.BytesOut)}   ·   Aldı: {EventSummary.Bytes(p.BytesIn)}   ·   Yerel ağ/bu bilgisayar: {EventSummary.Bytes(p.LocalBytes)}");
        if (p.BytesOut > 2 * p.BytesIn && p.BytesOut > 1_000_000) Line("Aldığından belirgin fazla veri gönderiyor (yükleme ağırlıklı).", Ui.Amber);
        if (p.Domains.Count > 0)
        {
            c.SelectionFont = new Font("Segoe UI", 9f, FontStyle.Bold); c.SelectionColor = Color.Black;
            c.AppendText("Konuştuğu yerler (en çok gönderilenden):\n");
            foreach (var d in p.Domains.Values.OrderByDescending(d => d.BytesOut).ThenByDescending(d => d.BytesIn).Take(25))
            {
                var tag = d.Tracker is { } t ? $"  [{t.CategoryName} — {t.Owner}]" : d.IsDomain ? "" : "  [alan adı bilinmiyor]";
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
