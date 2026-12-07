namespace PrivacyWindows.Core.Capability;

/// <summary>
/// Windows'un CapabilityAccessManager\ConsentStore kaydındaki tek bir girdi:
/// bir kullanıcı için bir yeteneğe (kamera/mikrofon/konum) bir programın erişim bilgisi.
/// Platformdan bağımsızdır; kayıt defterinden okuma Service projesinde yapılır.
/// </summary>
/// <param name="Hive">Girdinin bulunduğu kovan: kullanıcı SID'i ya da makine geneli için "HKLM".</param>
/// <param name="Capability">Yetenek adı: "webcam", "microphone", "location".</param>
/// <param name="App">Program: paket adı ya da exe yolu. Yeteneğin kök anahtarı (genel ayar) için boş metin.</param>
/// <param name="IsPackaged">Mağaza/paketli uygulama ise true, klasik exe ise false.</param>
/// <param name="Permission">İzin değeri ("Allow", "Deny" ya da yok).</param>
/// <param name="LastUsedStart">Son kullanım başlangıcı, FILETIME (0 = hiç kullanılmamış).</param>
/// <param name="LastUsedStop">Son kullanım bitişi, FILETIME (0 ya da başlangıçtan küçükse hâlâ kullanımda).</param>
public sealed record ConsentEntry(
    string Hive,
    string Capability,
    string App,
    bool IsPackaged,
    string? Permission,
    long LastUsedStart,
    long LastUsedStop)
{
    /// <summary>Anlık görüntüde girdiyi tekil olarak tanımlayan anahtar.</summary>
    public string Key => $"{Hive}|{Capability}|{App}";

    /// <summary>Program şu anda yeteneği kullanıyor mu (başlamış, henüz bitmemiş).</summary>
    public bool InUse => LastUsedStart > 0 && (LastUsedStop == 0 || LastUsedStop < LastUsedStart);

    /// <summary>Kullanım başlangıcı UTC; hiç kullanılmamışsa null.</summary>
    public DateTime? StartUtc => ToUtc(LastUsedStart);

    /// <summary>Kullanım bitişi UTC; bitmemişse ya da yoksa null.</summary>
    public DateTime? StopUtc => InUse ? null : ToUtc(LastUsedStop);

    /// <summary>
    /// NonPackaged anahtar adını exe yoluna çevirir: Windows "\" yerine "#" kullanır.
    /// Örn. "C:#Program Files#app.exe" → "C:\Program Files\app.exe".
    /// </summary>
    public static string DecodeNonPackagedName(string keyName) => keyName.Replace('#', '\\');

    /// <summary>FILETIME değerini UTC zamana çevirir; 0 ya da geçersizse null.</summary>
    public static DateTime? ToUtc(long fileTime)
    {
        if (fileTime <= 0) return null;
        try { return DateTime.FromFileTimeUtc(fileTime); }
        catch (ArgumentOutOfRangeException) { return null; }
    }
}
