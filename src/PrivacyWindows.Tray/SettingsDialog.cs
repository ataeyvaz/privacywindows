using PrivacyWindows.Core.Settings;

namespace PrivacyWindows.Tray;

/// <summary>Ayarlar penceresi: gece saatleri, bildirimler, günlük özet. Kaydedince kullanıcı dosyasına yazar.</summary>
internal sealed class SettingsDialog : Form
{
    private readonly UserSettings _s;
    private readonly CheckBox _night = new() { Text = "Gece kuralı: kamera/mikrofon/konum gece kullanılırsa bulgu üret", AutoSize = true };
    private readonly NumericUpDown _from = new() { Minimum = 0, Maximum = 23, Width = 50 };
    private readonly NumericUpDown _to = new() { Minimum = 0, Maximum = 23, Width = 50 };
    private readonly CheckBox _locked = new() { Text = "Ekran KİLİTLİYKEN kamera/mikrofon/konum kullanılırsa UYARI üret", AutoSize = true };
    private readonly TextBox _countries = new() { Width = 120, PlaceholderText = "CN,RU" };
    private readonly CheckBox _nAccess = new() { Text = "Kamera/mikrofon/konum erişiminde balon göster", AutoSize = true };
    private readonly CheckBox _nOnlySus = new() { Text = "   …yalnızca gece ya da kilitliyken olanlarda", AutoSize = true };
    private readonly CheckBox _nAlert = new() { Text = "Şüpheli program zinciri uyarısında balon göster", AutoSize = true };
    private readonly CheckBox _nPersist = new() { Text = "Yeni başlangıç girdisi / zamanlanmış görev / servis eklenince balon göster", AutoSize = true };
    private readonly CheckBox _nService = new() { Text = "İzleme servisi durduğunda/kaldırıldığında balon göster", AutoSize = true };
    private readonly CheckBox _nArchive = new() { Text = "Arşivleme sonucunda balon göster", AutoSize = true };
    private readonly CheckBox _daily = new() { Text = "Günlük özet balonu göster, saat:", AutoSize = true };
    private readonly Label _geoInfo = new() { AutoSize = false, Width = 456, Height = 56, ForeColor = Ui.Gray };
    private readonly Button _geoUpdate = new() { Text = "GeoIP veritabanını güncelle (internetten indirir)…", AutoSize = true };
    private readonly NumericUpDown _dailyHour = new() { Minimum = 0, Maximum = 23, Width = 50 };

    public SettingsDialog(UserSettings settings)
    {
        _s = settings;
        Text = "Ayarlar";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        ClientSize = new Size(520, Math.Min(660, Screen.FromPoint(Cursor.Position).WorkingArea.Height - 80));
        Font = new Font("Segoe UI", 9.5f);

        var flow = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true, Padding = new Padding(14) };
        void Add(Control c, int top = 6) { c.Margin = new Padding(0, top, 0, 0); flow.Controls.Add(c); }
        void Title(string t) => Add(new Label { Text = t, AutoSize = true, Font = new Font("Segoe UI Semibold", 10.5f), ForeColor = Color.FromArgb(0x1F, 0x4E, 0x79) }, 14);

        Title("Gece saatleri");
        Add(_night);
        var hours = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.LeftToRight };
        hours.Controls.AddRange([new Label { Text = "Gece başlangıcı:", AutoSize = true, Margin = new Padding(0, 6, 4, 0) }, _from,
            new Label { Text = "bitişi:", AutoSize = true, Margin = new Padding(12, 6, 4, 0) }, _to,
            new Label { Text = "(yerel saat; 22 → 6 gibi gece yarısını aşan aralık olur)", AutoSize = true, ForeColor = Ui.Gray, Margin = new Padding(8, 6, 0, 0) }]);
        Add(hours);
        Add(_locked);

        Title("Sunucu ülkeleri (isteğe bağlı)");
        var cc = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.LeftToRight };
        cc.Controls.AddRange([new Label { Text = "İzlenecek ülke kodları:", AutoSize = true, Margin = new Padding(0, 6, 4, 0) }, _countries]);
        Add(cc);
        Add(_geoInfo, 2);
        RefreshGeoInfo();
        _geoUpdate.Click += async (_, _) => await UpdateGeo();
        Add(_geoUpdate, 4);

        Title("Bildirimler (tepsi balonları)");
        foreach (var c in new Control[] { _nAccess, _nOnlySus, _nAlert, _nPersist, _nService, _nArchive }) Add(c, 3);
        var daily = new FlowLayoutPanel { AutoSize = true, FlowDirection = FlowDirection.LeftToRight };
        daily.Controls.AddRange([_daily, _dailyHour]);
        Add(daily, 10);

        Add(new Label
        {
            Text = "Bu ayarlar yalnızca neyin vurgulanacağını belirler. İzleme servisi her zaman her şeyi kaydeder; ayarlar bilgisayarınızdan dışarı gönderilmez.",
            AutoSize = false, Width = 456, Height = 60, ForeColor = Ui.Gray
        }, 14);

        var ok = new Button { Text = "Kaydet", DialogResult = DialogResult.OK, Width = 90 };
        var cancel = new Button { Text = "Vazgeç", DialogResult = DialogResult.Cancel, Width = 90 };
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, FlowDirection = FlowDirection.RightToLeft, Height = 44, Padding = new Padding(10, 6, 10, 0) };
        buttons.Controls.AddRange([cancel, ok]);
        Controls.Add(flow);
        Controls.Add(buttons);
        AcceptButton = ok;
        CancelButton = cancel;

        _night.CheckedChanged += (_, _) => _from.Enabled = _to.Enabled = _night.Checked;
        _nAccess.CheckedChanged += (_, _) => _nOnlySus.Enabled = _nAccess.Checked;
        _daily.CheckedChanged += (_, _) => _dailyHour.Enabled = _daily.Checked;
        FormClosing += (_, e) => { if (DialogResult == DialogResult.OK) Apply(); };

        _night.Checked = _s.NightRuleEnabled; _from.Value = Math.Clamp(_s.NightStartHour, 0, 23); _to.Value = Math.Clamp(_s.NightEndHour, 0, 23);
        _locked.Checked = _s.LockedRuleEnabled; _countries.Text = _s.WatchCountries;
        _nAccess.Checked = _s.NotifyAccess; _nOnlySus.Checked = _s.NotifyAccessOnlyWhenSuspicious;
        _nAlert.Checked = _s.NotifyAlerts; _nPersist.Checked = _s.NotifyPersistence; _nService.Checked = _s.NotifyService; _nArchive.Checked = _s.NotifyArchive;
        _daily.Checked = _s.DailySummaryEnabled; _dailyHour.Value = Math.Clamp(_s.DailySummaryHour, 0, 23);
        _from.Enabled = _to.Enabled = _night.Checked;
        _nOnlySus.Enabled = _nAccess.Checked;
        _dailyHour.Enabled = _daily.Checked;
    }

    private void RefreshGeoInfo()
    {
        var geo = UserSettings.CurrentGeo;
        _geoInfo.Text = geo.IsLoaded
            ? $"GeoIP veritabanı: {geo.Source} ({geo.Count:N0} IPv4 aralığı). Ülke bilgisi yaklaşıktır (CDN/VPN gerçek konumu gizleyebilir). Güncelleme yalnızca bu düğmeyle, sizin isteğinizle yapılır."
            : "GeoIP veritabanı yüklenemedi: ülke özelliği kapalı.";
    }

    /// <summary>Kullanıcı onaylarsa GeoIP dosyasını indirir (tek elle başlatılan ağ isteği); sonucu gösterir.</summary>
    private async Task UpdateGeo()
    {
        var msg = "Bu işlem İNTERNETE bağlanır: https://download.db-ip.com adresinden aylık \"IP to Country Lite\" dosyası (~4 MB) indirilir.\n\n" +
                  "• Bilgisayarınızdan hiçbir veri gönderilmez; sunucu yalnızca standart bir indirme isteği (genel IP adresiniz ve \"PrivacyWindows\" adı) görür.\n" +
                  "• Dosya doğrulanmadan kullanılmaz; hata olursa mevcut veri değişmez.\n" +
                  "• Otomatik güncelleme yoktur; bunu yalnızca siz başlatırsınız.\n\nİndirilsin mi?";
        if (MessageBox.Show(this, msg, "GeoIP güncelle", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
        _geoUpdate.Enabled = false;
        _geoUpdate.Text = "İndiriliyor…";
        try
        {
            var r = await PrivacyWindows.Core.Network.GeoIpUpdater.UpdateAsync();
            if (r.Ok) { UserSettings.ReloadGeo(); }
            MessageBox.Show(this, r.Message, "GeoIP güncelle", MessageBoxButtons.OK, r.Ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }
        finally
        {
            _geoUpdate.Text = "GeoIP veritabanını güncelle (internetten indirir)…";
            _geoUpdate.Enabled = true;
            RefreshGeoInfo();
        }
    }

    private void Apply()
    {
        _s.NightRuleEnabled = _night.Checked; _s.NightStartHour = (int)_from.Value; _s.NightEndHour = (int)_to.Value;
        _s.LockedRuleEnabled = _locked.Checked; _s.WatchCountries = _countries.Text.Trim();
        _s.NotifyAccess = _nAccess.Checked; _s.NotifyAccessOnlyWhenSuspicious = _nOnlySus.Checked;
        _s.NotifyAlerts = _nAlert.Checked; _s.NotifyPersistence = _nPersist.Checked; _s.NotifyService = _nService.Checked; _s.NotifyArchive = _nArchive.Checked;
        _s.DailySummaryEnabled = _daily.Checked; _s.DailySummaryHour = (int)_dailyHour.Value;
        if (!_s.Save()) MessageBox.Show(this, "Ayarlar dosyaya yazılamadı; yalnızca bu oturumda geçerli olacak.", "Ayarlar", MessageBoxButtons.OK, MessageBoxIcon.Warning);
    }
}
