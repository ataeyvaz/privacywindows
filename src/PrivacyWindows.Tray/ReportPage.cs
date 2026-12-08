using System.Diagnostics;
using PrivacyWindows.Core.Analysis;

namespace PrivacyWindows.Tray;

/// <summary>
/// Rapor: seçilen dönemin düz Türkçe özetini gösterir; "Kaydet ve aç" ile HTML dosyası olarak
/// Belgelerim\PrivacyWindows altına yazar. Rapor yalnızca bu bilgisayarda üretilir, hiçbir yere gönderilmez.
/// </summary>
internal sealed class ReportPage : UserControl
{
    private readonly WebBrowser _browser = new() { Dock = DockStyle.Fill, ScriptErrorsSuppressed = true, AllowWebBrowserDrop = false, IsWebBrowserContextMenuEnabled = false };
    private readonly Button _save = new() { Text = "Kaydet ve tarayıcıda aç", AutoSize = true };
    private readonly Label _note = new() { AutoSize = true, ForeColor = Ui.Gray, Margin = new Padding(8, 8, 0, 0) };
    private string _html = "";
    private string _title = "";

    public ReportPage()
    {
        var bar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6) };
        bar.Controls.Add(_save);
        bar.Controls.Add(_note);
        Controls.Add(_browser);
        Controls.Add(bar);
        _save.Click += (_, _) => Save();
    }

    /// <summary>Raporu üretip gösterir.</summary>
    public void Show(ActivityReport r, string title, bool? chainOk)
    {
        _title = title;
        _html = ReportBuilder.Html(r, title, chainOk);
        _browser.DocumentText = _html;
        _note.Text = "Dönem: " + title + " (üstteki dönem seçiciyle değişir)";
    }

    private void Save()
    {
        if (_html.Length == 0) return;
        try
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "PrivacyWindows");
            Directory.CreateDirectory(dir);
            var file = Path.Combine(dir, $"rapor-{DateTime.Now:yyyyMMdd-HHmm}.html");
            File.WriteAllText(file, _html, new System.Text.UTF8Encoding(true));
            Process.Start(new ProcessStartInfo(file) { UseShellExecute = true });
            _note.Text = "Kaydedildi: " + file;
        }
        catch (Exception ex) { MessageBox.Show(this, "Rapor kaydedilemedi: " + ex.Message, "Hata", MessageBoxButtons.OK, MessageBoxIcon.Warning); }
    }
}
