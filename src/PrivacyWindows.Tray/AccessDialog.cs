using PrivacyWindows.Core.Capability;
using PrivacyWindows.Core.Evidence;

namespace PrivacyWindows.Tray;

/// <summary>
/// Bir program kamera/mikrofon/konum gibi bir yeteneği kullandığında (bildirime tıklanınca) açılan küçük karar penceresi:
/// yoksay, güvenilir işaretle, programı kapat, (Mağaza uygulamasıysa) izni kapat, Windows ayarlarını aç.
/// Hiçbir işlem sessizce yapılmaz; hepsi bu pencerede kullanıcı tıklayınca olur.
/// </summary>
internal sealed class AccessDialog : Form
{
    public AccessDialog(string app, string capability, bool packaged, DateTime whenUtc)
    {
        var name = packaged ? app : EventSummary.ShortName(app);
        var capName = CapabilityCatalog.Name(capability);
        Text = "Erişim bildirimi";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        TopMost = true;
        ClientSize = new Size(500, 250);
        Font = new Font("Segoe UI", 9.5f);

        Controls.Add(new Label
        {
            Text = $"{name}\n{capName} kullanıyor ({whenUtc.ToLocalTime():HH:mm:ss}).",
            Location = new Point(16, 12), Size = new Size(468, 50), Font = new Font("Segoe UI Semibold", 11f)
        });
        Controls.Add(new Label
        {
            Text = packaged
                ? "Bu bir Mağaza uygulaması: izni kapatabilirsiniz (kaydınızda \"Deny\" yazılır, istediğiniz zaman geri açılır)."
                : "Bu klasik bir masaüstü programı: Windows bunlar için program bazlı izin tutmaz. Programı kapatabilir ya da Windows'un genel gizlilik ayarını açabilirsiniz.",
            Location = new Point(16, 64), Size = new Size(468, 54), ForeColor = Ui.Gray
        });

        var y = 128;
        Button B(string text, int x, Action act, bool enabled = true)
        {
            var b = new Button { Text = text, Location = new Point(x, y), Size = new Size(228, 32), Enabled = enabled };
            b.Click += (_, _) => act();
            Controls.Add(b);
            return b;
        }
        B("Yoksay", 16, Close);
        B(Program.Settings.IsTrusted(app) ? "Güvenilir işaretini kaldır" : "Güvenilir olarak işaretle", 256, () =>
        {
            Program.Settings.SetTrusted(app, !Program.Settings.IsTrusted(app));
            Program.Settings.Save();
            Close();
        }, !packaged);
        y += 40;
        B("Programı kapat", 16, () =>
        {
            var n = PermissionTools.CloseProgram(app);
            MessageBox.Show(this, n > 0 ? $"{n} süreç kapatıldı." : "Çalışan süreç bulunamadı ya da kapatılamadı (yönetici yetkisi gerekebilir).", "Programı kapat", MessageBoxButtons.OK, MessageBoxIcon.Information);
            if (n > 0) Close();
        }, !packaged);
        B(packaged ? $"{capName} iznini KAPAT" : "Windows gizlilik ayarlarını aç", 256, () =>
        {
            if (packaged)
            {
                var ok = PermissionTools.SetPackagedPermission(capability, app, allow: false);
                MessageBox.Show(this, ok ? $"{name} için {capName} izni kapatıldı. Geri açmak için Envanter sekmesini kullanın." : "İzin değiştirilemedi.", "İzin", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                if (ok) Close();
            }
            else PermissionTools.OpenPrivacySettings(capability);
        });
        y += 40;
        B("Programlar sekmesinde göster", 16, () => { OpenInPanel?.Invoke(app); Close(); });
        if (packaged) B("Windows gizlilik ayarlarını aç", 256, () => PermissionTools.OpenPrivacySettings(capability));
        Controls.Add(new Label { Text = "Kayıt her durumda deftere yazılır; bu pencere yalnızca karar vermenize yardım eder.", Location = new Point(16, 216), Size = new Size(468, 24), ForeColor = Ui.Gray, Font = new Font("Segoe UI", 8.5f) });
    }

    /// <summary>"Programlar sekmesinde göster" seçildi.</summary>
    public event Action<string>? OpenInPanel;
}
