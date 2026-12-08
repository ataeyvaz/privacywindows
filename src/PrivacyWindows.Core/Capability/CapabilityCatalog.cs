namespace PrivacyWindows.Core.Capability;

/// <summary>
/// Windows ConsentStore yeteneklerinin (CapabilityAccessManager) Türkçe adları ve izleme önceliği.
/// Kamera/mikrofon/konum eskiden beri izlenir; diğer duyarlı yetenekler (dosya, kişiler, bildirimler, ekran yakalama…)
/// aynı mekanizmayla izlenebilir.
/// </summary>
public static class CapabilityCatalog
{
    private static readonly Dictionary<string, string> Names = new(StringComparer.OrdinalIgnoreCase)
    {
        ["webcam"] = "kamera", ["microphone"] = "mikrofon", ["location"] = "konum",
        ["broadFileSystemAccess"] = "tüm dosyalar", ["documentsLibrary"] = "belgeler", ["picturesLibrary"] = "resimler",
        ["videosLibrary"] = "videolar", ["musicLibrary"] = "müzik", ["contacts"] = "kişiler", ["appointments"] = "takvim",
        ["email"] = "e-posta", ["chat"] = "mesajlar", ["phoneCall"] = "telefon görüşmeleri", ["phoneCallHistory"] = "arama geçmişi",
        ["userNotificationListener"] = "bildirimleri okuma", ["userAccountInformation"] = "hesap bilgileri",
        ["bluetooth"] = "bluetooth", ["bluetoothSync"] = "bluetooth eşitleme", ["usb"] = "USB aygıtları",
        ["humanInterfaceDevice"] = "klavye/fare benzeri aygıtlar", ["serialCommunication"] = "seri port", ["radios"] = "radyolar (Wi-Fi/BT aç-kapa)",
        ["graphicsCaptureProgrammatic"] = "ekran yakalama", ["graphicsCaptureWithoutBorder"] = "kenarlıksız ekran yakalama",
        ["activity"] = "etkinlik geçmişi", ["appDiagnostics"] = "diğer uygulamaların tanılama bilgisi", ["gazeInput"] = "göz takibi",
        ["wifiData"] = "Wi-Fi verisi", ["wiFiDirect"] = "Wi-Fi Direct", ["cellularData"] = "hücresel veri", ["userDataTasks"] = "görevler",
        ["sensors.custom"] = "özel sensörler"
    };

    /// <summary>
    /// Gerçek zamanlı izlenen (kullanım başlangıç/bitiş kaydı yazılan) yetenekler: kamera, mikrofon, konum ve
    /// gizliliği en çok ilgilendiren ek yetenekler. Diğerleri envanterde izin durumuyla görünür.
    /// </summary>
    public static readonly string[] Monitored =
    [
        "webcam", "microphone", "location",
        "broadFileSystemAccess", "documentsLibrary", "picturesLibrary", "videosLibrary",
        "contacts", "userNotificationListener", "graphicsCaptureProgrammatic", "graphicsCaptureWithoutBorder",
        "userAccountInformation", "appointments", "email", "chat", "phoneCallHistory", "bluetooth", "usb"
    ];

    /// <summary>
    /// Kullanıcı başında değilken/gece kullanılması doğrudan şüpheli sayılan (kural ve bildirim kapsamındaki) yetenekler.
    /// Dosya kütüphaneleri gibi sık ve meşru kullanılanlar yalnızca kayda ve envantere girer; gece/kilit kuralı ve balon üretmez.
    /// </summary>
    public static readonly IReadOnlySet<string> Sensitive = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "webcam", "microphone", "location", "graphicsCaptureProgrammatic", "graphicsCaptureWithoutBorder", "userNotificationListener"
    };

    /// <summary>Yetenek "duyarlı" (kural/bildirim kapsamında) mı?</summary>
    public static bool IsSensitive(string capability) => Sensitive.Contains(capability);

    /// <summary>Yeteneğin Türkçe adı; bilinmiyorsa ham ad.</summary>
    public static string Name(string capability) => Names.TryGetValue(capability, out var n) ? n : capability;
}
