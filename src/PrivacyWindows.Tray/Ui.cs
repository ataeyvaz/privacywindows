using PrivacyWindows.Core.Analysis;

namespace PrivacyWindows.Tray;

/// <summary>Arayüz ortak yardımcıları: renkler, yazı tipleri, küçük kartlar.</summary>
internal static class Ui
{
    public static readonly Color Green = Color.FromArgb(0x2E, 0x8B, 0x57);
    public static readonly Color Red = Color.FromArgb(0xC6, 0x28, 0x28);
    public static readonly Color Amber = Color.FromArgb(0xB2, 0x6A, 0x00);
    public static readonly Color Gray = Color.FromArgb(0x60, 0x60, 0x60);

    public static Color RowColor(Severity s) => s switch
    {
        Severity.Uyari => Color.FromArgb(0xFF, 0xE0, 0xE0),
        Severity.Dikkat => Color.FromArgb(0xFF, 0xF3, 0xCD),
        _ => SystemColors.Window
    };

    public static string SeverityText(Severity s) => s switch { Severity.Uyari => "UYARI", Severity.Dikkat => "Dikkat", _ => "Bilgi" };

    public static ListView NewList(params (string Name, int Width)[] columns)
    {
        var lv = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = true, HideSelection = false, MultiSelect = false };
        foreach (var (n, w) in columns) lv.Columns.Add(n, w);
        return lv;
    }

    /// <summary>Başlıklı küçük değer kartı; değer etiketi döndürülür (rengi/yazısı güncellenir).</summary>
    public static (Panel Card, Label Value, Label Sub) NewCard(string title, int width = 170)
    {
        var card = new Panel { Width = width, Height = 78, BorderStyle = BorderStyle.FixedSingle, Margin = new Padding(0, 0, 8, 0), BackColor = Color.White };
        var t = new Label { Text = title, Dock = DockStyle.Top, Height = 20, ForeColor = Gray, Padding = new Padding(6, 4, 0, 0), Font = new Font("Segoe UI", 8.5f) };
        var v = new Label { Dock = DockStyle.Top, Height = 32, Padding = new Padding(6, 0, 0, 0), Font = new Font("Segoe UI Semibold", 14f), Text = "—", AutoEllipsis = true };
        var s = new Label { Dock = DockStyle.Fill, Padding = new Padding(6, 0, 0, 0), ForeColor = Gray, Font = new Font("Segoe UI", 8f), AutoEllipsis = true };
        card.Controls.Add(s);
        card.Controls.Add(v);
        card.Controls.Add(t);
        return (card, v, s);
    }

    public static string Ago(DateTime utc)
    {
        var d = DateTime.UtcNow - utc;
        return d.TotalSeconds < 90 ? $"{(int)d.TotalSeconds} sn önce"
            : d.TotalMinutes < 90 ? $"{(int)d.TotalMinutes} dk önce"
            : d.TotalHours < 48 ? $"{(int)d.TotalHours} sa önce"
            : $"{(int)d.TotalDays} gün önce";
    }
}
