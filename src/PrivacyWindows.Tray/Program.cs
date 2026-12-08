using System.Security.Cryptography;
using System.Text;

namespace PrivacyWindows.Tray;

internal static class Program
{
    /// <summary>Kullanıcı ayarları (tepsi ve panel paylaşır; Ayarlar penceresi aynı nesneyi günceller).</summary>
    internal static PrivacyWindows.Core.Settings.UserSettings Settings { get; } = PrivacyWindows.Core.Settings.UserSettings.Load();

    /// <summary>
    /// Tepsi uygulamasının girişi. Oturum başına tek örnek çalışır; ikinci açılış mevcut paneli öne getirir.
    /// İsteğe bağlı: <c>--DataDir=&lt;klasör&gt;</c> (geliştirme defteri için).
    /// </summary>
    [STAThread]
    private static void Main(string[] args)
    {
        var dataDir = args.Select(a => a.Split('=', 2)).FirstOrDefault(p => p.Length == 2 && p[0] == "--DataDir")?[1]
            ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PrivacyWindows");
        var dbPath = Path.GetFullPath(Path.Combine(dataDir, "evidence.db"));

        var id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(dbPath.ToUpperInvariant())))[..16];
        using var mutex = new Mutex(true, @"Local\PrivacyWindowsTray-" + id, out var first);
        using var showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\PrivacyWindowsTrayShow-" + id);
        var watch = args.Contains("--watch"); // zamanlanmış gözcü: sessiz, yalnızca tepsi yoksa başlatır
        if (!first)
        {
            if (!watch) showEvent.Set(); // çalışan örneğe "paneli göster" de (gözcü panel açmaz)
            return;
        }
        if (watch)
        {
            if (File.Exists(ExitFlagPath)) return; // kullanıcı "Tepsiden çık" dedi: yeniden başlatma
            LogInfo("Gözcü: tepsi çalışmıyordu (beklenmedik kapanma ya da oturum açılışı), yeniden başlatıldı");
        }
        else ClearExitFlag(); // elle/oturum açılışında başlatma: bilerek-kapatma işaretini sıfırla

        ApplicationConfiguration.Initialize();
        // Beklenmedik hata uygulamayı sessizce öldürmesin: arayüz iş parçacığı hataları kaydedilir ve uygulama sürer;
        // diğer hatalar da (çökmeden önce) dosyaya yazılır. İzleme zaten serviste, bu uygulamadan bağımsızdır.
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => LogError("Arayüz hatası", e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) => LogError("Kapanıştan önceki hata", e.ExceptionObject as Exception);
        Application.Run(new TrayApp(dbPath, showEvent, args.Contains("--show")));
    }

    /// <summary>Kullanıcı "Tepsiden çık" dediyse yazılan işaret dosyası; gözcü bunu görünce tepsiyi yeniden başlatmaz.</summary>
    internal static string ExitFlagPath => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PrivacyWindows", "tray-exit.flag");

    /// <summary>Bilgi satırını tray-error.log dosyasına yazar (yalnızca yerel).</summary>
    internal static void LogInfo(string what)
    {
        try
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PrivacyWindows");
            Directory.CreateDirectory(dir);
            File.AppendAllText(Path.Combine(dir, "tray-error.log"), $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {what}" + Environment.NewLine);
        }
        catch (Exception) { }
    }

    /// <summary>Bilerek çıkış işaretini yazar (gözcü bir sonraki elle başlatmaya kadar dokunmaz).</summary>
    internal static void MarkDeliberateExit()
    {
        try { Directory.CreateDirectory(Path.GetDirectoryName(ExitFlagPath)!); File.WriteAllText(ExitFlagPath, DateTime.Now.ToString("O")); }
        catch (Exception) { /* yazılamazsa gözcü yeniden başlatır; zararsız */ }
    }

    /// <summary>Bilerek çıkış işaretini siler.</summary>
    internal static void ClearExitFlag()
    {
        try { File.Delete(ExitFlagPath); } catch (Exception) { }
    }

    /// <summary>Hatayı %LOCALAPPDATA%\PrivacyWindows	ray-error.log dosyasına yazar (yalnızca yerel).</summary>
    internal static void LogError(string what, Exception? ex)
    {
        try
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PrivacyWindows");
            Directory.CreateDirectory(dir);
            File.AppendAllText(Path.Combine(dir, "tray-error.log"), $"{DateTime.Now:yyyy-MM-dd HH:mm:ss} {what}: {ex}" + Environment.NewLine + Environment.NewLine);
        }
        catch (Exception) { /* günlük de yazılamıyorsa yapılacak bir şey yok */ }
    }
}
