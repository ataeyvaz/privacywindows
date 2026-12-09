using System.Reflection;

namespace PrivacyWindows.Tray;

/// <summary>Yardım penceresi: "Nasıl yapılır" rehberi ve "Hakkında" sekmesi. Yalnızca gösterim; hiçbir şey göndermez.</summary>
internal sealed class HelpDialog : Form
{
    /// <summary>Pencereyi kurar; <paramref name="dbPath"/> hakkında sekmesinde defter yolu olarak gösterilir.</summary>
    public HelpDialog(string dbPath)
    {
        Text = "Yardım";
        Size = new Size(760, 640);
        MinimumSize = new Size(560, 420);
        StartPosition = FormStartPosition.CenterParent;
        Font = new Font("Segoe UI", 9.5f);

        var tabs = new TabControl { Dock = DockStyle.Fill };
        var how = new TabPage("Nasıl yapılır");
        var about = new TabPage("Hakkında");
        how.Controls.Add(Box(HowTo()));
        about.Controls.Add(Box(About(dbPath)));
        tabs.TabPages.AddRange([how, about]);
        var close = new Button { Text = "Kapat", Dock = DockStyle.Bottom, Height = 32, DialogResult = DialogResult.OK };
        Controls.Add(tabs);
        Controls.Add(close);
        AcceptButton = CancelButton = close;
    }

    private static RichTextBox Box(IEnumerable<(bool Head, string Text)> lines)
    {
        var b = new RichTextBox { Dock = DockStyle.Fill, ReadOnly = true, BackColor = Color.White, BorderStyle = BorderStyle.None, DetectUrls = false };
        foreach (var (head, text) in lines)
        {
            b.SelectionFont = head ? new Font("Segoe UI Semibold", 10.5f) : new Font("Segoe UI", 9.5f);
            b.SelectionColor = head ? Color.FromArgb(0x1F, 0x4E, 0x79) : Color.Black;
            b.AppendText((head ? "\n" : "") + text + "\n");
        }
        b.SelectionStart = 0;
        b.ScrollToCaret();
        return b;
    }

    private static IEnumerable<(bool, string)> HowTo() =>
    [
        (true, "Bir programın ne yaptığını görmek"),
        (false, "Programlar sekmesinde programı seç: sağdaki kartta kim imzalamış, kim başlatmış, hangi alan adlarına ne kadar veri gönderdiği, hangi alan adının ne işe yaradığı (reklam/telemetri/analitik) ve kamera-mikrofon geçmişi görünür. Risk sütunu bulguların toplam puanıdır."),
        (true, "Çalışmayan (kurulu) programları görmek"),
        (false, "Programlar sekmesindeki \"kurulu ama çalışmayan programları da göster\" kutusu açıksa hiç çalışmamış programlar gri listelenir. Çalıştıkları anda etkinlikleri kaydedilmeye başlar."),
        (true, "Bir programa güvenmek (sürekli uyarı gelmesin)"),
        (false, "Programı seç → \"Güvenilir olarak işaretle\". Uyarılar Bilgi düzeyine iner, balon çıkmaz; ama kayıt ve kart sürer. İmza sahibi değişirse ya da imza bozulursa yine UYARI verilir."),
        (true, "Kamera/mikrofon/konum balonuna karar vermek"),
        (false, "Balona tıklayınca karar penceresi açılır: yoksay, güvenilir işaretle, programı kapat, (Mağaza uygulamasıysa) izni kapat, Windows gizlilik ayarını aç. Masaüstü (klasik) programları için Windows program bazlı izin tutmaz; onlarda \"programı kapat\" ya da genel ayar kullanılır."),
        (true, "İzinleri görmek ve kapatmak"),
        (false, "Envanter sekmesi hangi programa hangi iznin verildiğini listeler. Mağaza uygulamaları için \"Seçili izni kapat/aç\" düğmesi vardır. Program kartında da \"Windows izinleri\" bölümü bulunur."),
        (true, "Programı internetten kesmek"),
        (false, "Programı seç → \"İnternetten kes…\". Windows Güvenlik Duvarı'na kural eklenir (UAC ister). Aynı düğmeyle geri açılır. Windows'un kendi programları ve PrivacyWindows engellenemez."),
        (true, "Telemetri / izleyici alan adını engellemek"),
        (false, "Programlar sekmesi → \"Alan adı engelle…\". Seçili programın izleyici alan adları listelenir; işaretle, istersen elle alan adı ekle, \"Uygula\" (UAC ister). Hosts dosyasına işaretli bir bölüm yazılır. Geri almak için işareti kaldırıp yeniden uygula. Sınır: yalnızca tam alan adı; şifreli DNS (DoH) kullanan program engeli aşabilir; Defender bulut koruması (wdcp) engellenirse koruma zayıflar."),
        (true, "Geçmişi aramak ve arşivlemek"),
        (false, "Olaylar ve Zaman çizelgesi sekmeleri geçmişi gösterir. \"Geçmişi arşivle…\" eski kayıtları sıkıştırılmış, SHA-256 mühürlü bir arşive TAŞIR (silmez); defter küçülür. \"Defteri doğrula\" zincirin bozulup bozulmadığını denetler."),
        (true, "Ayarlar"),
        (false, "Gece saatleri, ekran kilitliyken kural, izlenecek ülkeler ve bildirimler. Ayarlar yalnızca neyin vurgulanacağını belirler; servis her zaman her şeyi kaydeder."),
        (true, "Pencereyi kapatırsam?"),
        (false, "Panel tepsiye gizlenir, izleme servisi çalışmaya devam eder (servis, oturum açılmadan da çalışır). Tamamen çıkmak için tepsi simgesi → \"Tepsiden çık\" (yalnızca arayüz kapanır, izleme sürer). Tepsi çökerse \"gözcü\" görevi en geç 5 dakikada sessizce yeniden başlatır; \"Tepsiden çık\" ile bilerek kapattıysan, siz yeniden açana kadar başlatmaz."),
    ];

    private static IEnumerable<(bool, string)> About(string dbPath)
    {
        var asm = Assembly.GetExecutingAssembly();
        var ver = asm.GetName().Version?.ToString(3) ?? "?";
        string built;
        try { built = File.GetLastWriteTime(Environment.ProcessPath ?? asm.Location).ToString("d MMMM yyyy HH:mm"); } catch (Exception) { built = "?"; }
        return
        [
            (true, "PrivacyWindows"),
            (false, $"Sürüm {ver} · yapı: {built}"),
            (false, "Bilgisayardaki programların kamera/mikrofon/konum erişimlerini, ağ bağlantılarını, DNS sorgularını ve süreç olaylarını açılıştan itibaren izler, kurcalanamaz bir kanıt defterine yazar ve raporlar. Felsefe: gözetlemeyi engelleyemiyorsan, görünür kıl."),
            (false, "Geliştirenler: Claude usta & Ata\nİletişim: ataeyvaz@gmail.com"),
            (true, "Gizlilik ilkeleri"),
            (false, "• Hiçbir kullanıcı verisi bilgisayardan dışarı çıkmaz: analitik, çökme raporu ya da bulut yok. Program kendiliğinden internete hiçbir şey sormaz; tek istisna, Ayarlar'daki \"GeoIP veritabanını güncelle\" düğmesidir (yalnızca siz basarsanız, db-ip.com'dan dosya indirir).\n• Ağ trafiğinin yalnızca adresi, boyutu ve zamanı kaydedilir; içerik, başlık, parola toplanmaz. HTTPS çözülmez (ara sertifika yok).\n• Üçüncü parti telemetri bileşeni yok."),
            (true, "Nasıl çalışır"),
            (false, "İzleme, açılışta başlayan Windows servisinde (LocalSystem) yapılır; bu pencere (tepsi) yalnızca okur. Kayıtlar eklemeli bir SQLite defterindedir ve her kayıt bir öncekinin SHA-256 özetine bağlıdır; servis durması da kayıt altındadır."),
            (true, "Konumlar"),
            (false, $"Kanıt defteri: {dbPath}\nArşivler: aynı klasörün altı\nAyarlar: %LOCALAPPDATA%\\PrivacyWindows\\settings.json\nHata günlüğü: %LOCALAPPDATA%\\PrivacyWindows\\tray-error.log"),
            (true, "Üçüncü taraf veri"),
            (false, PrivacyWindows.Core.Network.GeoIpDatabase.Attribution + " Ülke eşleştirmesi tamamen bu bilgisayarda yapılır; hiçbir adres dışarı gönderilmez."),
            (true, "Sınırlar"),
            (false, "Listede olmayan bir alan adı \"güvenli\" demek değildir, yalnızca sınıflandırılamamıştır. Yönetici yetkisine sahip biri defteri tamamen silebilir; bu durumda zincir ve heartbeat boşlukları bunu gösterir."),
        ];
    }
}
