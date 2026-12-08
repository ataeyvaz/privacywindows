using System.Diagnostics;
using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Tray;

/// <summary>
/// "Geçmişi arşivle" penceresi: defterin boyutu/yaşı, seçilen süreden eski kaç kayıt taşınacağı ve
/// mevcut arşivler. Arşivleme SİLME değildir (sıkıştırılıp mühürlenir). Panel salt-okur olduğundan istek servise
/// dosya olarak bırakılır; sonucu servis deftere yazar ve tepsi balonla bildirir.
/// </summary>
internal sealed class RetentionDialog : Form
{
    private readonly string _dataDir;
    private readonly string _dbPath;
    private readonly NumericUpDown _days = new() { Minimum = RetentionPolicy.MinKeepDays, Maximum = RetentionPolicy.MaxKeepDays, Value = RetentionPolicy.DefaultKeepDays, Width = 70 };
    private readonly Label _info = new() { Dock = DockStyle.Top, Height = 150, Padding = new Padding(4) };
    private readonly Label _preview = new() { Dock = DockStyle.Top, Height = 44, Padding = new Padding(4), ForeColor = Ui.Amber };
    private readonly ListBox _archives = new() { Dock = DockStyle.Fill, IntegralHeight = false };
    private readonly Button _go = new() { Text = "Arşivle", AutoSize = true };

    public RetentionDialog(string dbPath)
    {
        _dbPath = dbPath;
        _dataDir = Path.GetDirectoryName(dbPath)!;
        Text = "Geçmişi arşivle";
        Size = new Size(640, 560);
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;

        var row = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(6), WrapContents = false };
        row.Controls.AddRange([
            new Label { Text = "Şu kadar günden ESKİ kayıtları arşivle:", AutoSize = true, Margin = new Padding(0, 7, 4, 0) }, _days,
            new Label { Text = "gün", AutoSize = true, Margin = new Padding(0, 7, 12, 0) }, _go]);
        var open = new Button { Text = "Arşiv klasörünü aç", AutoSize = true };
        var close = new Button { Text = "Kapat", AutoSize = true, DialogResult = DialogResult.Cancel };
        var bottom = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, FlowDirection = FlowDirection.RightToLeft, Padding = new Padding(6) };
        bottom.Controls.AddRange([close, open]);

        var group = new GroupBox { Text = "Mevcut arşivler", Dock = DockStyle.Fill };
        group.Controls.Add(_archives);
        Controls.Add(group);
        Controls.Add(bottom);
        Controls.Add(_preview);
        Controls.Add(row);
        Controls.Add(_info);
        CancelButton = close;

        _days.ValueChanged += (_, _) => Refresh_();
        _go.Click += (_, _) => Go();
        open.Click += (_, _) =>
        {
            var dir = RetentionPolicy.ArchiveDir(_dataDir);
            if (Directory.Exists(dir)) Process.Start(new ProcessStartInfo(dir) { UseShellExecute = true });
            else MessageBox.Show(this, "Henüz arşiv klasörü yok (ilk arşivlemede oluşur).", "Bilgi");
        };
        Refresh_();
    }

    private void Refresh_()
    {
        try
        {
            using var r = new EvidenceReader(_dbPath);
            long size = 0;
            foreach (var ext in new[] { "", "-wal" }) try { size += new FileInfo(_dbPath + ext).Length; } catch (IOException) { }
            var oldest = r.Oldest();
            var cutoff = DateTime.UtcNow.AddDays(-(double)_days.Value);
            var n = r.CountBefore(cutoff);
            _info.Text = "ARŞİVLEME NEDİR?\n"
                + "Eski kayıtlar silinmez: sıkıştırılmış bir arşiv dosyasına taşınır, zincire SHA-256'lı bir mühür kaydı eklenir.\n"
                + "Böylece defter küçülür, ama geçmiş kanıt olarak durur ve 'Defteri doğrula' arşivleri de denetler.\n"
                + "Servis ayrıca otomatik arşivler (en eski kayıt 37 günden eskiyse ya da defter 500 MB'ı aşarsa). Servis hiçbir şeyi kalıcı silmez.\n\n"
                + $"Defter: {r.Count():N0} kayıt, {size / 1048576.0:0.#} MB, en eski kayıt: {oldest?.ToLocalTime():dd.MM.yyyy HH:mm}";
            _preview.Text = n > 0
                ? $"Bu ayarla {n:N0} kayıt arşive taşınır (tahmini kazanç ≈ {size / 1048576.0 * n / Math.Max(1, r.Count()):0.#} MB)."
                : "Bu ayarla taşınacak kadar eski kayıt yok.";
            _go.Enabled = n > 0;
        }
        catch (Exception ex) { _info.Text = "Defter okunamadı: " + ex.Message; _go.Enabled = false; }

        _archives.Items.Clear();
        var dir = RetentionPolicy.ArchiveDir(_dataDir);
        if (Directory.Exists(dir))
            foreach (var f in new DirectoryInfo(dir).GetFiles("evidence-*.zip").OrderByDescending(f => f.Name))
                _archives.Items.Add($"{f.Name}   ({f.Length / 1048576.0:0.##} MB, {f.LastWriteTime:dd.MM.yyyy HH:mm})");
        if (_archives.Items.Count == 0) _archives.Items.Add("(henüz arşiv yok)");
    }

    private void Go()
    {
        var days = (int)_days.Value;
        if (MessageBox.Show(this, $"{days} günden eski kayıtlar arşive taşınacak (silinmeyecek, mühürlenecek).\nServis bu sırada birkaç saniye yazmayı bekletebilir. Devam edilsin mi?",
                "Arşivleme onayı", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        try
        {
            RetentionPolicy.RequestArchive(_dataDir, days);
            MessageBox.Show(this, "İstek servise iletildi. Bitince tepsiden bildirim gelir ve Olaylar'da 'archive.seal' kaydı görünür.",
                "İstek gönderildi", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or DirectoryNotFoundException or IOException)
        {
            MessageBox.Show(this, "İstek bırakılamadı: " + ex.Message + "\n\n'requests' klasörüne yazma izni yok ya da klasör yok. kur.bat ile servisi yeniden kurun (izni o ayarlar).",
                "Hata", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }
}
