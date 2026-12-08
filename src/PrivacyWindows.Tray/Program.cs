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
        if (!first)
        {
            showEvent.Set(); // çalışan örneğe "paneli göster" de
            return;
        }

        ApplicationConfiguration.Initialize();
        // Beklenmedik hata uygulamayı sessizce öldürmesin: arayüz iş parçacığı hataları kaydedilir ve uygulama sürer;
        // diğer hatalar da (çökmeden önce) dosyaya yazılır. İzleme zaten serviste, bu uygulamadan bağımsızdır.
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => LogError("Arayüz hatası", e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) => LogError("Kapanıştan önceki hata", e.ExceptionObject as Exception);
        Application.Run(new TrayApp(dbPath, showEvent, args.Contains("--show")));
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
